// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "aegean_rt: " fmt

#include <linux/atomic.h>
#include <linux/cgroup.h>
#include <linux/err.h>
#include <linux/export.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/rculist.h>
#include <linux/rcupdate.h>
#include <linux/rhashtable.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/tracepoint.h>
#include <net/sock.h>

#include "../internal.h"

struct obj_elem {
	struct rhash_head         node;
	struct rcu_head           rcu;
	unsigned long             key;
	struct aegean_obj_storage *st;
	u8                        data[] __aligned(8);
};

struct aegean_obj_storage {
	struct list_head   list;
	struct list_head   type_node;
	struct rcu_head    rcu;
	char               name[AEGEAN_RT_NAME_MAX];
	enum aegean_obj_type type;
	size_t             value_size;
	u32                max_entries;
	aegean_obj_dtor_fn dtor;
	void              *dtor_priv;
	struct rhashtable  rht;
	atomic64_t         count;
	atomic64_t         auto_purged;
	bool               destroying;
};

static const struct rhashtable_params obj_rht_params = {
	.key_len             = sizeof(unsigned long),
	.key_offset          = offsetof(struct obj_elem, key),
	.head_offset         = offsetof(struct obj_elem, node),
	.automatic_shrinking = true,
};

static DEFINE_MUTEX(obj_mutex);
static LIST_HEAD(obj_all_list);
static struct list_head obj_type_lists[AEGEAN_OBJ_TYPE_MAX];
static int obj_type_users[AEGEAN_OBJ_TYPE_MAX];

static void obj_elem_free_rcu(struct rcu_head *rcu)
{
	struct obj_elem *el = container_of(rcu, struct obj_elem, rcu);

	if (el->st && el->st->dtor)
		el->st->dtor(el->data, el->st->dtor_priv);
	kfree(el);
}

static void obj_purge_key(enum aegean_obj_type type, unsigned long key)
{
	struct aegean_obj_storage *st;

	if (!key)
		return;

	rcu_read_lock();
	list_for_each_entry_rcu(st, &obj_type_lists[type], type_node) {
		struct obj_elem *el;

		if (READ_ONCE(st->destroying))
			continue;
		el = rhashtable_lookup(&st->rht, &key, obj_rht_params);
		if (el && rhashtable_remove_fast(&st->rht, &el->node,
						 obj_rht_params) == 0) {
			atomic64_dec(&st->count);
			atomic64_inc(&st->auto_purged);
			call_rcu(&el->rcu, obj_elem_free_rcu);
		}
	}
	rcu_read_unlock();
}

/* ==================== Lazy Destructor Probes ==================== */

static struct tracepoint *tp_sched_process_free;

static void find_tp_cb(struct tracepoint *tp, void *priv)
{
	if (!strcmp(tp->name, "sched_process_free"))
		tp_sched_process_free = tp;
}

static void tp_task_free_cb(void *data, struct task_struct *p)
{
	obj_purge_key(AEGEAN_OBJ_TASK, (unsigned long)p);
}

static struct kprobe kp_sk_destruct;
static int kp_sk_destruct_cb(struct kprobe *p, struct pt_regs *regs)
{
	struct rcu_head *head =
		(struct rcu_head *)regs_get_kernel_argument(regs, 0);

	if (head) {
		struct sock *sk = container_of(head, struct sock, sk_rcu);

		obj_purge_key(AEGEAN_OBJ_SK, (unsigned long)sk);
	}
	return 0;
}

static struct kprobe kp_destroy_inode;
static int kp_destroy_inode_cb(struct kprobe *p, struct pt_regs *regs)
{
	struct inode *ino = (struct inode *)regs_get_kernel_argument(regs, 0);

	if (ino)
		obj_purge_key(AEGEAN_OBJ_INODE, (unsigned long)ino);
	return 0;
}

struct cgrp_ret_data {
	unsigned long cgrp_ptr;
};

static struct kretprobe krp_cgrp_destroy;
static int krp_cgrp_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct cgrp_ret_data *d = (struct cgrp_ret_data *)ri->data;

	d->cgrp_ptr = regs_get_kernel_argument(regs, 0);
	return 0;
}

static int krp_cgrp_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct cgrp_ret_data *d = (struct cgrp_ret_data *)ri->data;

	if (regs_return_value(regs) == 0 && d->cgrp_ptr)
		obj_purge_key(AEGEAN_OBJ_CGRP, d->cgrp_ptr);
	return 0;
}

static int obj_attach_probe_locked(enum aegean_obj_type type)
{
	int err = 0;

	if (obj_type_users[type] > 0) {
		obj_type_users[type]++;
		return 0;
	}

	switch (type) {
	case AEGEAN_OBJ_TASK:
		if (!tp_sched_process_free)
			for_each_kernel_tracepoint(find_tp_cb, NULL);
		if (!tp_sched_process_free)
			return -ENOENT;
		err = tracepoint_probe_register(tp_sched_process_free,
						tp_task_free_cb, NULL);
		break;
	case AEGEAN_OBJ_SK:
		memset(&kp_sk_destruct, 0, sizeof(kp_sk_destruct));
		kp_sk_destruct.symbol_name = "__sk_destruct";
		kp_sk_destruct.pre_handler = kp_sk_destruct_cb;
		err = register_kprobe(&kp_sk_destruct);
		break;
	case AEGEAN_OBJ_INODE:
		memset(&kp_destroy_inode, 0, sizeof(kp_destroy_inode));
		kp_destroy_inode.symbol_name = "destroy_inode";
		kp_destroy_inode.pre_handler = kp_destroy_inode_cb;
		err = register_kprobe(&kp_destroy_inode);
		break;
	case AEGEAN_OBJ_CGRP:
		memset(&krp_cgrp_destroy, 0, sizeof(krp_cgrp_destroy));
		krp_cgrp_destroy.kp.symbol_name = "cgroup_destroy_locked";
		krp_cgrp_destroy.entry_handler = krp_cgrp_entry;
		krp_cgrp_destroy.handler = krp_cgrp_ret;
		krp_cgrp_destroy.data_size = sizeof(struct cgrp_ret_data);
		krp_cgrp_destroy.maxactive = 64;
		err = register_kretprobe(&krp_cgrp_destroy);
		break;
	default:
		return -EINVAL;
	}

	if (!err)
		obj_type_users[type] = 1;
	return err;
}

static void obj_detach_probe_locked(enum aegean_obj_type type)
{
	if (obj_type_users[type] <= 0)
		return;
	obj_type_users[type]--;
	if (obj_type_users[type] > 0)
		return;

	switch (type) {
	case AEGEAN_OBJ_TASK:
		if (tp_sched_process_free)
			tracepoint_probe_unregister(tp_sched_process_free,
						    tp_task_free_cb, NULL);
		break;
	case AEGEAN_OBJ_SK:
		unregister_kprobe(&kp_sk_destruct);
		break;
	case AEGEAN_OBJ_INODE:
		unregister_kprobe(&kp_destroy_inode);
		break;
	case AEGEAN_OBJ_CGRP:
		unregister_kretprobe(&krp_cgrp_destroy);
		break;
	default:
		break;
	}
	synchronize_rcu();
}

/* ==================== Public API ==================== */

struct aegean_obj_storage *
aegean_obj_storage_create(const char *name, enum aegean_obj_type type,
			  size_t value_size, u32 max_entries,
			  aegean_obj_dtor_fn dtor, void *dtor_priv)
{
	struct aegean_obj_storage *st;
	int err;

	if (!name || !name[0] || value_size == 0 ||
	    type <= 0 || type >= AEGEAN_OBJ_TYPE_MAX)
		return ERR_PTR(-EINVAL);
	if (strnlen(name, AEGEAN_RT_NAME_MAX) >= AEGEAN_RT_NAME_MAX)
		return ERR_PTR(-ENAMETOOLONG);

	st = kzalloc(sizeof(*st), GFP_KERNEL);
	if (!st)
		return ERR_PTR(-ENOMEM);

	strscpy(st->name, name, sizeof(st->name));
	st->type = type;
	st->value_size = value_size;
	st->max_entries = max_entries;
	st->dtor = dtor;
	st->dtor_priv = dtor_priv;

	err = rhashtable_init(&st->rht, &obj_rht_params);
	if (err) {
		kfree(st);
		return ERR_PTR(err);
	}

	mutex_lock(&obj_mutex);
	err = obj_attach_probe_locked(type);
	if (err) {
		mutex_unlock(&obj_mutex);
		rhashtable_destroy(&st->rht);
		kfree(st);
		return ERR_PTR(err);
	}
	list_add_tail(&st->list, &obj_all_list);
	list_add_tail_rcu(&st->type_node, &obj_type_lists[type]);
	mutex_unlock(&obj_mutex);

	return st;
}
EXPORT_SYMBOL_GPL(aegean_obj_storage_create);

void *aegean_obj_storage_get(struct aegean_obj_storage *st,
			     const void *obj_ptr, bool create)
{
	unsigned long key = (unsigned long)obj_ptr;
	struct obj_elem *el, *existing;

	if (IS_ERR_OR_NULL(st) || !obj_ptr || READ_ONCE(st->destroying))
		return NULL;

	el = rhashtable_lookup(&st->rht, &key, obj_rht_params);
	if (el || !create)
		return el ? el->data : NULL;

	if (st->max_entries > 0 &&
	    atomic64_read(&st->count) >= (s64)st->max_entries)
		return NULL;

	el = kzalloc(sizeof(*el) + st->value_size, GFP_ATOMIC);
	if (!el)
		return NULL;

	el->key = key;
	el->st = st;

	existing = rhashtable_lookup_get_insert_fast(&st->rht, &el->node,
						     obj_rht_params);
	if (!existing) {
		atomic64_inc(&st->count);
		return el->data;
	}

	kfree(el);
	if (IS_ERR(existing))
		return NULL;
	return existing->data;
}
EXPORT_SYMBOL_GPL(aegean_obj_storage_get);

int aegean_obj_storage_del(struct aegean_obj_storage *st, const void *obj_ptr)
{
	unsigned long key = (unsigned long)obj_ptr;
	struct obj_elem *el;
	int ret = -ENOENT;

	if (IS_ERR_OR_NULL(st) || !obj_ptr)
		return -EINVAL;

	rcu_read_lock();
	el = rhashtable_lookup(&st->rht, &key, obj_rht_params);
	if (el && rhashtable_remove_fast(&st->rht, &el->node,
					 obj_rht_params) == 0) {
		atomic64_dec(&st->count);
		call_rcu(&el->rcu, obj_elem_free_rcu);
		ret = 0;
	}
	rcu_read_unlock();
	return ret;
}
EXPORT_SYMBOL_GPL(aegean_obj_storage_del);

static void obj_rht_free_cb(void *ptr, void *arg)
{
	struct obj_elem *el = ptr;

	if (el->st && el->st->dtor)
		el->st->dtor(el->data, el->st->dtor_priv);
	kfree(el);
}

void aegean_obj_storage_destroy(struct aegean_obj_storage *st)
{
	if (IS_ERR_OR_NULL(st))
		return;

	mutex_lock(&obj_mutex);
	WRITE_ONCE(st->destroying, true);
	list_del_rcu(&st->type_node);
	list_del(&st->list);
	obj_detach_probe_locked(st->type);
	mutex_unlock(&obj_mutex);

	synchronize_rcu();
	rhashtable_free_and_destroy(&st->rht, obj_rht_free_cb, NULL);
	kfree(st);
}
EXPORT_SYMBOL_GPL(aegean_obj_storage_destroy);

u32 aegean_obj_storage_count(void)
{
	struct aegean_obj_storage *st;
	u32 cnt = 0;

	mutex_lock(&obj_mutex);
	list_for_each_entry(st, &obj_all_list, list)
		cnt++;
	mutex_unlock(&obj_mutex);
	return cnt;
}

void aegean_obj_storage_dump(struct seq_file *m)
{
	struct aegean_obj_storage *st;

	mutex_lock(&obj_mutex);
	seq_puts(m, "[Object Local Storages]\n");
	list_for_each_entry(st, &obj_all_list, list) {
		seq_printf(m, "  name=%-20s type=%-2d val=%-5zu entries=%-8lld auto_purged=%lld\n",
			   st->name, st->type, st->value_size,
			   atomic64_read(&st->count),
			   atomic64_read(&st->auto_purged));
	}
	mutex_unlock(&obj_mutex);
}

int aegean_obj_storage_init(void)
{
	int i;

	for (i = 0; i < AEGEAN_OBJ_TYPE_MAX; i++) {
		INIT_LIST_HEAD(&obj_type_lists[i]);
		obj_type_users[i] = 0;
	}
	return 0;
}

void aegean_obj_storage_exit(void)
{
	struct aegean_obj_storage *st, *tmp;

	mutex_lock(&obj_mutex);
	list_for_each_entry_safe(st, tmp, &obj_all_list, list) {
		WRITE_ONCE(st->destroying, true);
		list_del_rcu(&st->type_node);
		list_del(&st->list);
		obj_detach_probe_locked(st->type);
		synchronize_rcu();
		rhashtable_free_and_destroy(&st->rht, obj_rht_free_cb, NULL);
		kfree(st);
	}
	mutex_unlock(&obj_mutex);
}
