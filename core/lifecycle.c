// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "aegean_rt: " fmt

#include <linux/atomic.h>
#include <linux/err.h>
#include <linux/export.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "internal.h"

static DEFINE_MUTEX(lifecycle_mutex);
static LIST_HEAD(point_list);
static const struct aegean_backend *backend_table[AEGEAN_RT_HOOK_TYPE_MAX];
static atomic64_t stat_auto_detaches = ATOMIC64_INIT(0);

/* ==================== Backend registry ==================== */

int aegean_backend_register(const struct aegean_backend *b)
{
	if (!b || b->type == 0 || b->type >= AEGEAN_RT_HOOK_TYPE_MAX ||
	    !b->owner || !b->name || !b->name[0] ||
	    !b->attach || !b->detach || !b->matches)
		return -EINVAL;

	mutex_lock(&lifecycle_mutex);
	if (backend_table[b->type]) {
		mutex_unlock(&lifecycle_mutex);
		return -EEXIST;
	}
	backend_table[b->type] = b;
	mutex_unlock(&lifecycle_mutex);

	pr_info("backend '%s' registered (type=%u)\n", b->name, b->type);
	aegean_rt_log("backend", "registered '%s' type=%u", b->name, b->type);
	return 0;
}
EXPORT_SYMBOL_GPL(aegean_backend_register);

void aegean_backend_unregister(u32 type)
{
	const struct aegean_backend *b;

	if (type == 0 || type >= AEGEAN_RT_HOOK_TYPE_MAX)
		return;

	mutex_lock(&lifecycle_mutex);
	b = backend_table[type];
	backend_table[type] = NULL;
	mutex_unlock(&lifecycle_mutex);

	if (b) {
		pr_info("backend '%s' unregistered (type=%u)\n", b->name, type);
		aegean_rt_log("backend", "unregistered '%s' type=%u",
			      b->name, type);
	}
}
EXPORT_SYMBOL_GPL(aegean_backend_unregister);

/* ==================== Point & CB helpers ==================== */

void aegean_point_set_priv(struct aegean_point *pt, void *priv)
{
	if (pt)
		pt->backend_priv = priv;
}
EXPORT_SYMBOL_GPL(aegean_point_set_priv);

void *aegean_point_get_priv(const struct aegean_point *pt)
{
	return pt ? pt->backend_priv : NULL;
}
EXPORT_SYMBOL_GPL(aegean_point_get_priv);

const char *aegean_point_name(const struct aegean_point *pt)
{
	return pt ? pt->name : "";
}
EXPORT_SYMBOL_GPL(aegean_point_name);

const void *aegean_cb_ops(const struct aegean_cb *cb)
{
	return cb ? cb->ops : NULL;
}
EXPORT_SYMBOL_GPL(aegean_cb_ops);

void *aegean_cb_priv(const struct aegean_cb *cb)
{
	return cb ? cb->priv : NULL;
}
EXPORT_SYMBOL_GPL(aegean_cb_priv);

/* Minimal lock-free hot-path primitives (caller holds rcu_read_lock) */
struct aegean_cb *aegean_enter(struct aegean_point *pt)
{
	struct aegean_cb *cb;

	if (unlikely(!pt))
		return NULL;

	cb = rcu_dereference(pt->active_cb);
	if (unlikely(!cb || !percpu_ref_tryget_live(&cb->ref)))
		return NULL;

	if (likely(pt->invocations))
		this_cpu_inc(*pt->invocations);
	return cb;
}
EXPORT_SYMBOL_GPL(aegean_enter);

void aegean_exit(struct aegean_cb *cb)
{
	if (likely(cb))
		percpu_ref_put(&cb->ref);
}
EXPORT_SYMBOL_GPL(aegean_exit);

static u64 point_sum_invocations(const struct aegean_point *pt)
{
	u64 total = 0;
	int cpu;

	if (!pt->invocations)
		return 0;
	for_each_possible_cpu(cpu)
		total += READ_ONCE(*per_cpu_ptr(pt->invocations, cpu));
	return total;
}

static void cb_ref_release(struct percpu_ref *ref)
{
	struct aegean_cb *cb = container_of(ref, struct aegean_cb, ref);

	complete(&cb->drained);
}

static void cb_kill_and_wait(struct aegean_cb *cb)
{
	if (!cb || cb->killed)
		return;

	cb->killed = true;
	synchronize_rcu();
	percpu_ref_kill(&cb->ref);
	wait_for_completion(&cb->drained);
	percpu_ref_exit(&cb->ref);

	aegean_async_drain_cb(cb);
}

static struct aegean_cb *cb_alloc(const struct aegean_desc *desc)
{
	struct aegean_cb *cb;
	int err;

	cb = kzalloc(sizeof(*cb), GFP_KERNEL);
	if (!cb)
		return ERR_PTR(-ENOMEM);

	init_completion(&cb->drained);
	spin_lock_init(&cb->async_lock);
	INIT_LIST_HEAD(&cb->timers);
	INIT_LIST_HEAD(&cb->works);
	cb->ops = desc->ops;
	cb->priv = desc->priv;

	err = percpu_ref_init(&cb->ref, cb_ref_release, 0, GFP_KERNEL);
	if (err) {
		kfree(cb);
		return ERR_PTR(err);
	}
	return cb;
}

static void point_free_rcu(struct rcu_head *rcu)
{
	struct aegean_point *pt = container_of(rcu, struct aegean_point, rcu);

	free_percpu(pt->invocations);
	kfree(pt);
}

static void point_put(struct aegean_point *pt)
{
	if (pt && refcount_dec_and_test(&pt->refcnt))
		call_rcu(&pt->rcu, point_free_rcu);
}

static struct aegean_point *point_find_locked(const char *name)
{
	struct aegean_point *pt;

	list_for_each_entry(pt, &point_list, list) {
		if (!strcmp(pt->name, name))
			return pt;
	}
	return NULL;
}

/* Detach the active policy on pt (caller holds lifecycle_mutex). */
static void point_detach_active_locked(struct aegean_point *pt,
				       bool mark_superseded)
{
	struct aegean_cb *cb;

	cb = rcu_dereference_protected(pt->active_cb,
				       lockdep_is_held(&lifecycle_mutex));
	rcu_assign_pointer(pt->active_cb, NULL);

	if (pt->backend_attached) {
		pt->backend->detach(pt);
		pt->backend_attached = false;
		module_put(pt->backend->owner);
	}

	if (!list_empty(&pt->list))
		list_del_init(&pt->list);

	if (cb) {
		if (mark_superseded)
			cb->superseded = true;
		cb_kill_and_wait(cb);
	}
}

/* ==================== Public Policy API ==================== */

struct aegean_handle *aegean_attach(const struct aegean_desc *desc)
{
	const struct aegean_backend *b;
	struct aegean_point *pt;
	struct aegean_cb *new_cb, *old_cb;
	struct aegean_handle *h;
	int err;

	if (!desc || !desc->name || !desc->name[0] || !desc->ops)
		return ERR_PTR(-EINVAL);
	if (strnlen(desc->name, AEGEAN_RT_NAME_MAX) >= AEGEAN_RT_NAME_MAX)
		return ERR_PTR(-ENAMETOOLONG);
	if (desc->type == 0 || desc->type >= AEGEAN_RT_HOOK_TYPE_MAX)
		return ERR_PTR(-EINVAL);

	mutex_lock(&lifecycle_mutex);

	b = backend_table[desc->type];
	if (!b) {
		mutex_unlock(&lifecycle_mutex);
		return ERR_PTR(-EOPNOTSUPP);
	}

	new_cb = cb_alloc(desc);
	if (IS_ERR(new_cb)) {
		mutex_unlock(&lifecycle_mutex);
		return ERR_CAST(new_cb);
	}

	h = kzalloc(sizeof(*h), GFP_KERNEL);
	if (!h) {
		err = -ENOMEM;
		goto err_free_cb;
	}

	pt = point_find_locked(desc->name);
	if (pt) {
		/* Live swap: same name, verify backend type and target match */
		if (pt->type != desc->type || !pt->backend->matches(pt, desc)) {
			err = -EEXIST;
			goto err_free_h;
		}

		old_cb = rcu_dereference_protected(
			pt->active_cb, lockdep_is_held(&lifecycle_mutex));
		if (old_cb)
			old_cb->superseded = true;

		/* Atomic single-pointer swap: new traffic switches immediately */
		rcu_assign_pointer(pt->active_cb, new_cb);
		atomic64_inc(&pt->replacements);
		refcount_inc(&pt->refcnt);

		h->pt = pt;
		h->cb = new_cb;

		if (old_cb)
			cb_kill_and_wait(old_cb);

		pr_info("live-swapped policy '%s' (backend=%s, swaps=%lld)\n",
			pt->name, pt->backend->name,
			atomic64_read(&pt->replacements));
		aegean_rt_log("policy", "live-swapped '%s' swaps=%lld",
			      pt->name, atomic64_read(&pt->replacements));
		mutex_unlock(&lifecycle_mutex);
		return h;
	}

	/* Brand-new attachment point */
	pt = kzalloc(sizeof(*pt), GFP_KERNEL);
	if (!pt) {
		err = -ENOMEM;
		goto err_free_h;
	}

	pt->invocations = alloc_percpu(u64);
	if (!pt->invocations) {
		err = -ENOMEM;
		goto err_free_pt;
	}

	INIT_LIST_HEAD(&pt->list);
	refcount_set(&pt->refcnt, 1);
	strscpy(pt->name, desc->name, sizeof(pt->name));
	pt->type = desc->type;
	pt->backend = b;
	RCU_INIT_POINTER(pt->active_cb, new_cb);

	if (!try_module_get(b->owner)) {
		err = -ENODEV;
		goto err_free_pcpu;
	}

	err = b->attach(pt, desc);
	if (err) {
		module_put(b->owner);
		goto err_free_pcpu;
	}

	pt->backend_attached = true;
	list_add_tail(&pt->list, &point_list);

	h->pt = pt;
	h->cb = new_cb;

	pr_info("attached policy '%s' (backend=%s)\n", pt->name, b->name);
	aegean_rt_log("policy", "attached '%s' backend=%s", pt->name, b->name);
	mutex_unlock(&lifecycle_mutex);
	return h;

err_free_pcpu:
	free_percpu(pt->invocations);
err_free_pt:
	kfree(pt);
err_free_h:
	kfree(h);
err_free_cb:
	percpu_ref_exit(&new_cb->ref);
	kfree(new_cb);
	mutex_unlock(&lifecycle_mutex);
	return ERR_PTR(err);
}
EXPORT_SYMBOL_GPL(aegean_attach);

void aegean_detach(struct aegean_handle *h)
{
	struct aegean_point *pt;
	struct aegean_cb *cb;
	char name_copy[AEGEAN_RT_NAME_MAX];

	if (IS_ERR_OR_NULL(h))
		return;

	mutex_lock(&lifecycle_mutex);
	pt = h->pt;
	cb = h->cb;
	strscpy(name_copy, pt->name, sizeof(name_copy));

	if (!cb->superseded) {
		point_detach_active_locked(pt, false);
		pr_info("detached policy '%s'\n", name_copy);
		aegean_rt_log("policy", "detached '%s'", name_copy);
	} else {
		/* Already drained by live swap or FD-link auto-detach */
		cb_kill_and_wait(cb);
		pr_info("released superseded handle '%s'\n", name_copy);
	}

	kfree(cb);
	kfree(h);
	point_put(pt);
	mutex_unlock(&lifecycle_mutex);
}
EXPORT_SYMBOL_GPL(aegean_detach);

/* ==================== Control-plane helpers ==================== */

int aegean_point_verify(const char *name)
{
	int ret;

	mutex_lock(&lifecycle_mutex);
	ret = point_find_locked(name) ? 0 : -ENOENT;
	mutex_unlock(&lifecycle_mutex);
	return ret;
}

int aegean_point_detach_by_name(const char *name, bool from_fd_link)
{
	struct aegean_point *pt;

	mutex_lock(&lifecycle_mutex);
	pt = point_find_locked(name);
	if (!pt) {
		mutex_unlock(&lifecycle_mutex);
		return -ENOENT;
	}

	point_detach_active_locked(pt, true);
	if (from_fd_link)
		atomic64_inc(&stat_auto_detaches);
	mutex_unlock(&lifecycle_mutex);

	pr_info("%s-detached policy '%s'\n",
		from_fd_link ? "auto" : "ctl", name);
	aegean_rt_log(from_fd_link ? "fd_link" : "ctl",
		      "detached '%s'", name);
	return 0;
}

void aegean_point_detach_all(void)
{
	struct aegean_point *pt, *tmp;
	int count = 0;

	mutex_lock(&lifecycle_mutex);
	list_for_each_entry_safe(pt, tmp, &point_list, list) {
		char name_copy[AEGEAN_RT_NAME_MAX];

		strscpy(name_copy, pt->name, sizeof(name_copy));
		point_detach_active_locked(pt, true);
		count++;
		aegean_rt_log("ctl", "detach-all '%s'", name_copy);
	}
	mutex_unlock(&lifecycle_mutex);

	if (count)
		pr_info("detached all %d active policies\n", count);
}

void aegean_lifecycle_fill_stats(struct aegean_rt_stats *st)
{
	struct aegean_point *pt;
	u32 i;

	mutex_lock(&lifecycle_mutex);

	for (i = 1; i < AEGEAN_RT_HOOK_TYPE_MAX; i++) {
		const struct aegean_backend *b = backend_table[i];
		u32 active = 0;

		if (!b)
			continue;
		list_for_each_entry(pt, &point_list, list) {
			if (pt->type == i)
				active++;
		}
		if (st->backend_count < AEGEAN_RT_MAX_BACKENDS_INFO) {
			struct aegean_rt_backend_info *bi =
				&st->backends[st->backend_count];

			strscpy(bi->name, b->name, sizeof(bi->name));
			bi->type = b->type;
			bi->active_points = active;
		}
		st->backend_count++;
	}

	list_for_each_entry(pt, &point_list, list) {
		u64 calls = point_sum_invocations(pt);
		u64 swaps = (u64)atomic64_read(&pt->replacements);

		st->total_invocations += calls;
		st->total_replacements += swaps;

		if (st->point_count < AEGEAN_RT_MAX_POINTS_INFO) {
			struct aegean_rt_point_info *pi =
				&st->points[st->point_count];

			strscpy(pi->name, pt->name, sizeof(pi->name));
			strscpy(pi->backend_name, pt->backend->name,
				sizeof(pi->backend_name));
			pi->type = pt->type;
			pi->active = pt->backend_attached ? 1U : 0U;
			pi->invocations = calls;
			pi->replacements = swaps;
		}
		st->point_count++;
	}

	st->total_auto_detaches = (u64)atomic64_read(&stat_auto_detaches);
	mutex_unlock(&lifecycle_mutex);
}

void aegean_lifecycle_dump(struct seq_file *m)
{
	struct aegean_point *pt;
	u32 i;

	mutex_lock(&lifecycle_mutex);
	seq_puts(m, "[Registered Hook Backends]\n");
	for (i = 1; i < AEGEAN_RT_HOOK_TYPE_MAX; i++) {
		const struct aegean_backend *b = backend_table[i];

		if (b)
			seq_printf(m, "  type=%-2u name=%s\n", b->type, b->name);
	}

	seq_puts(m, "\n[Active Policies]\n");
	list_for_each_entry(pt, &point_list, list) {
		seq_printf(m, "  name=%-24s backend=%-16s calls=%-12llu swaps=%lld\n",
			   pt->name, pt->backend->name,
			   point_sum_invocations(pt),
			   atomic64_read(&pt->replacements));
	}
	mutex_unlock(&lifecycle_mutex);
}

int aegean_lifecycle_init(void)
{
	return 0;
}

void aegean_lifecycle_exit(void)
{
	aegean_point_detach_all();
}
