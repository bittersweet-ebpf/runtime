// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "aegean_rt: " fmt

#include <linux/atomic.h>
#include <linux/err.h>
#include <linux/export.h>
#include <linux/irqflags.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/percpu.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/vmalloc.h>

#include "../internal.h"

#define SLAB_DEFAULT_PCPU_CACHE		32U
#define SLAB_MAX_PCPU_CACHE		256U

struct slab_pcpu {
	void *head;
	u32   count;
};

struct aegean_slab {
	struct list_head        list;
	char                    name[AEGEAN_RT_NAME_MAX];
	size_t                  stride;
	u32                     max_objs;
	u32                     pcpu_cap;
	u8                     *pool;
	size_t                  pool_bytes;
	struct slab_pcpu __percpu *pcpu;
	spinlock_t              global_lock;
	void                   *global_head;
	u32                     global_count;
	atomic64_t              in_use;
	atomic64_t              allocs;
	atomic64_t              fails;
};

static DEFINE_MUTEX(slab_list_mutex);
static LIST_HEAD(slab_list);

static inline void **slot_next(void *obj)
{
	return (void **)obj;
}

struct aegean_slab *aegean_slab_create(const char *name, size_t obj_size,
				       u32 max_objs, u32 pcpu_cache)
{
	struct aegean_slab *s;
	size_t stride, bytes;
	u32 i;

	if (!name || !name[0] || obj_size == 0 || max_objs == 0)
		return ERR_PTR(-EINVAL);
	if (strnlen(name, AEGEAN_RT_NAME_MAX) >= AEGEAN_RT_NAME_MAX)
		return ERR_PTR(-ENAMETOOLONG);

	stride = max(sizeof(void *), ALIGN(obj_size, 8));
	if (max_objs > SIZE_MAX / stride)
		return ERR_PTR(-ENOMEM);
	bytes = stride * max_objs;

	if (pcpu_cache == 0)
		pcpu_cache = SLAB_DEFAULT_PCPU_CACHE;
	if (pcpu_cache > SLAB_MAX_PCPU_CACHE)
		pcpu_cache = SLAB_MAX_PCPU_CACHE;

	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return ERR_PTR(-ENOMEM);

	s->pool = vzalloc(bytes);
	if (!s->pool) {
		kfree(s);
		return ERR_PTR(-ENOMEM);
	}

	s->pcpu = alloc_percpu(struct slab_pcpu);
	if (!s->pcpu) {
		vfree(s->pool);
		kfree(s);
		return ERR_PTR(-ENOMEM);
	}

	strscpy(s->name, name, sizeof(s->name));
	s->stride = stride;
	s->max_objs = max_objs;
	s->pcpu_cap = pcpu_cache;
	s->pool_bytes = bytes;
	spin_lock_init(&s->global_lock);

	/* Thread all objects onto global freelist */
	s->global_head = NULL;
	for (i = max_objs; i > 0; i--) {
		void *obj = s->pool + (size_t)(i - 1) * stride;

		*slot_next(obj) = s->global_head;
		s->global_head = obj;
	}
	s->global_count = max_objs;

	mutex_lock(&slab_list_mutex);
	list_add_tail(&s->list, &slab_list);
	mutex_unlock(&slab_list_mutex);
	return s;
}
EXPORT_SYMBOL_GPL(aegean_slab_create);

void *aegean_slab_alloc(struct aegean_slab *s)
{
	struct slab_pcpu *pc;
	unsigned long flags;
	void *obj = NULL;

	if (IS_ERR_OR_NULL(s))
		return NULL;

	local_irq_save(flags);
	pc = this_cpu_ptr(s->pcpu);
	if (likely(pc->head)) {
		obj = pc->head;
		pc->head = *slot_next(obj);
		pc->count--;
		local_irq_restore(flags);
		atomic64_inc(&s->in_use);
		atomic64_inc(&s->allocs);
		return obj;
	}

	/* Refill batch from global list */
	spin_lock(&s->global_lock);
	if (s->global_head) {
		u32 batch = max(1U, s->pcpu_cap / 2);

		obj = s->global_head;
		s->global_head = *slot_next(obj);
		s->global_count--;
		batch--;

		while (batch > 0 && s->global_head) {
			void *o = s->global_head;

			s->global_head = *slot_next(o);
			s->global_count--;
			*slot_next(o) = pc->head;
			pc->head = o;
			pc->count++;
			batch--;
		}
	}
	spin_unlock(&s->global_lock);
	local_irq_restore(flags);

	if (obj) {
		atomic64_inc(&s->in_use);
		atomic64_inc(&s->allocs);
	} else {
		atomic64_inc(&s->fails);
	}
	return obj;
}
EXPORT_SYMBOL_GPL(aegean_slab_alloc);

void aegean_slab_free(struct aegean_slab *s, void *obj)
{
	struct slab_pcpu *pc;
	unsigned long flags;
	uintptr_t off;

	if (IS_ERR_OR_NULL(s) || !obj)
		return;

	if ((u8 *)obj < s->pool || (u8 *)obj >= s->pool + s->pool_bytes) {
		pr_warn_ratelimited("slab '%s': out-of-bounds free %p\n",
				    s->name, obj);
		return;
	}
	off = (uintptr_t)((u8 *)obj - s->pool);
	if (off % s->stride != 0) {
		pr_warn_ratelimited("slab '%s': misaligned free %p\n",
				    s->name, obj);
		return;
	}

	local_irq_save(flags);
	pc = this_cpu_ptr(s->pcpu);
	*slot_next(obj) = pc->head;
	pc->head = obj;
	pc->count++;

	if (unlikely(pc->count > s->pcpu_cap)) {
		u32 spill = max(1U, s->pcpu_cap / 2);

		spin_lock(&s->global_lock);
		while (spill > 0 && pc->head) {
			void *o = pc->head;

			pc->head = *slot_next(o);
			pc->count--;
			*slot_next(o) = s->global_head;
			s->global_head = o;
			s->global_count++;
			spill--;
		}
		spin_unlock(&s->global_lock);
	}
	local_irq_restore(flags);
	atomic64_dec(&s->in_use);
}
EXPORT_SYMBOL_GPL(aegean_slab_free);

void aegean_slab_destroy(struct aegean_slab *s)
{
	s64 leak;

	if (IS_ERR_OR_NULL(s))
		return;

	mutex_lock(&slab_list_mutex);
	list_del(&s->list);
	mutex_unlock(&slab_list_mutex);

	leak = atomic64_read(&s->in_use);
	if (leak != 0)
		pr_warn("slab '%s': destroyed with %lld objects still in use\n",
			s->name, leak);

	free_percpu(s->pcpu);
	vfree(s->pool);
	kfree(s);
}
EXPORT_SYMBOL_GPL(aegean_slab_destroy);

u32 aegean_slab_count(void)
{
	struct aegean_slab *s;
	u32 cnt = 0;

	mutex_lock(&slab_list_mutex);
	list_for_each_entry(s, &slab_list, list)
		cnt++;
	mutex_unlock(&slab_list_mutex);
	return cnt;
}

void aegean_slab_dump(struct seq_file *m)
{
	struct aegean_slab *s;

	mutex_lock(&slab_list_mutex);
	seq_puts(m, "[Per-CPU Slabs]\n");
	list_for_each_entry(s, &slab_list, list) {
		seq_printf(m, "  name=%-20s stride=%-5zu max=%-6u in_use=%-6lld allocs=%-10lld fails=%lld\n",
			   s->name, s->stride, s->max_objs,
			   atomic64_read(&s->in_use),
			   atomic64_read(&s->allocs),
			   atomic64_read(&s->fails));
	}
	mutex_unlock(&slab_list_mutex);
}

int aegean_slab_init(void)
{
	return 0;
}

void aegean_slab_exit(void)
{
	struct aegean_slab *s, *tmp;

	mutex_lock(&slab_list_mutex);
	list_for_each_entry_safe(s, tmp, &slab_list, list) {
		list_del(&s->list);
		free_percpu(s->pcpu);
		vfree(s->pool);
		kfree(s);
	}
	mutex_unlock(&slab_list_mutex);
}
