// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "aegean_rt: " fmt

#include <linux/atomic.h>
#include <linux/err.h>
#include <linux/export.h>
#include <linux/hrtimer.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/refcount.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>

#include "internal.h"

#define AEGEAN_VALID_TIMER_FLAGS	(AEGEAN_TIMER_F_SLEEPABLE)
#define AEGEAN_VALID_WQ_FLAGS		(AEGEAN_WQ_F_HIGHPRI)

struct aegean_timer {
	struct hrtimer    hrt;
	struct work_struct work;
	struct list_head  owner_node;
	struct aegean_cb *owner_cb;
	refcount_t        refcnt;
	spinlock_t        lock;
	bool              armed;
	bool              stopping;
	u64               interval_ns;
	u32               flags;
	aegean_timer_fn   fn;
	void             *priv;
	atomic64_t        fires;
};

struct aegean_work {
	struct work_struct work;
	struct list_head  owner_node;
	struct aegean_cb *owner_cb;
	refcount_t        refcnt;
	spinlock_t        lock;
	bool              stopping;
	u32               flags;
	aegean_work_fn    fn;
	void             *priv;
	atomic64_t        runs;
};

static struct workqueue_struct *rt_wq_normal;
static struct workqueue_struct *rt_wq_highpri;
static atomic_t stat_timers = ATOMIC_INIT(0);
static atomic_t stat_works = ATOMIC_INIT(0);

static void timer_put(struct aegean_timer *t)
{
	if (refcount_dec_and_test(&t->refcnt))
		kfree(t);
}

static void work_put(struct aegean_work *w)
{
	if (refcount_dec_and_test(&w->refcnt))
		kfree(w);
}

/* ==================== Managed Timer ==================== */

static void timer_sleepable_work(struct work_struct *ws)
{
	struct aegean_timer *t = container_of(ws, struct aegean_timer, work);
	enum aegean_timer_act act;
	unsigned long flags;
	bool rearm = false;
	u64 interval = 0;

	spin_lock_irqsave(&t->lock, flags);
	if (t->stopping) {
		spin_unlock_irqrestore(&t->lock, flags);
		return;
	}
	spin_unlock_irqrestore(&t->lock, flags);

	atomic64_inc(&t->fires);
	act = t->fn(t, t->priv);

	spin_lock_irqsave(&t->lock, flags);
	if (!t->stopping && act == AEGEAN_TIMER_RESTART && t->interval_ns > 0) {
		rearm = true;
		interval = t->interval_ns;
	} else {
		t->armed = false;
	}
	spin_unlock_irqrestore(&t->lock, flags);

	if (rearm)
		hrtimer_start(&t->hrt, ns_to_ktime(interval), HRTIMER_MODE_REL);
}

static enum hrtimer_restart timer_hrt_cb(struct hrtimer *hrt)
{
	struct aegean_timer *t = container_of(hrt, struct aegean_timer, hrt);
	enum aegean_timer_act act;
	unsigned long flags;

	spin_lock_irqsave(&t->lock, flags);
	if (t->stopping) {
		t->armed = false;
		spin_unlock_irqrestore(&t->lock, flags);
		return HRTIMER_NORESTART;
	}

	if (t->flags & AEGEAN_TIMER_F_SLEEPABLE) {
		queue_work(rt_wq_normal, &t->work);
		spin_unlock_irqrestore(&t->lock, flags);
		return HRTIMER_NORESTART;
	}
	spin_unlock_irqrestore(&t->lock, flags);

	atomic64_inc(&t->fires);
	act = t->fn(t, t->priv);

	spin_lock_irqsave(&t->lock, flags);
	if (!t->stopping && act == AEGEAN_TIMER_RESTART && t->interval_ns > 0) {
		hrtimer_forward_now(hrt, ns_to_ktime(t->interval_ns));
		spin_unlock_irqrestore(&t->lock, flags);
		return HRTIMER_RESTART;
	}
	t->armed = false;
	spin_unlock_irqrestore(&t->lock, flags);
	return HRTIMER_NORESTART;
}

static void timer_quiesce(struct aegean_timer *t, bool permanent)
{
	unsigned long flags;

	spin_lock_irqsave(&t->lock, flags);
	t->armed = false;
	if (permanent)
		t->stopping = true;
	spin_unlock_irqrestore(&t->lock, flags);

	hrtimer_cancel(&t->hrt);
	if (t->flags & AEGEAN_TIMER_F_SLEEPABLE)
		cancel_work_sync(&t->work);
}

struct aegean_timer *aegean_timer_create(struct aegean_handle *owner,
					 aegean_timer_fn fn,
					 void *priv, u32 flags)
{
	struct aegean_timer *t;
	unsigned long irqflags;

	if (!fn || (flags & ~AEGEAN_VALID_TIMER_FLAGS))
		return ERR_PTR(-EINVAL);

	t = kzalloc(sizeof(*t), GFP_KERNEL);
	if (!t)
		return ERR_PTR(-ENOMEM);

	hrtimer_setup(&t->hrt, timer_hrt_cb, CLOCK_MONOTONIC, HRTIMER_MODE_REL);
	INIT_WORK(&t->work, timer_sleepable_work);
	INIT_LIST_HEAD(&t->owner_node);
	refcount_set(&t->refcnt, 1);
	spin_lock_init(&t->lock);
	t->flags = flags;
	t->fn = fn;
	t->priv = priv;

	if (!IS_ERR_OR_NULL(owner) && owner->cb) {
		struct aegean_cb *cb = owner->cb;

		spin_lock_irqsave(&cb->async_lock, irqflags);
		if (cb->async_closing) {
			spin_unlock_irqrestore(&cb->async_lock, irqflags);
			kfree(t);
			return ERR_PTR(-ESHUTDOWN);
		}
		t->owner_cb = cb;
		list_add_tail(&t->owner_node, &cb->timers);
		spin_unlock_irqrestore(&cb->async_lock, irqflags);
	}

	atomic_inc(&stat_timers);
	return t;
}
EXPORT_SYMBOL_GPL(aegean_timer_create);

int aegean_timer_start(struct aegean_timer *t, u64 delay_ns, u64 interval_ns)
{
	unsigned long flags;

	if (IS_ERR_OR_NULL(t))
		return -EINVAL;

	spin_lock_irqsave(&t->lock, flags);
	if (t->stopping) {
		spin_unlock_irqrestore(&t->lock, flags);
		return -ESHUTDOWN;
	}
	t->interval_ns = interval_ns;
	t->armed = true;
	hrtimer_start(&t->hrt, ns_to_ktime(delay_ns), HRTIMER_MODE_REL);
	spin_unlock_irqrestore(&t->lock, flags);
	return 0;
}
EXPORT_SYMBOL_GPL(aegean_timer_start);

void aegean_timer_stop(struct aegean_timer *t)
{
	if (IS_ERR_OR_NULL(t))
		return;
	timer_quiesce(t, false);
}
EXPORT_SYMBOL_GPL(aegean_timer_stop);

void aegean_timer_destroy(struct aegean_timer *t)
{
	struct aegean_cb *cb;
	unsigned long flags;

	if (IS_ERR_OR_NULL(t))
		return;

	cb = t->owner_cb;
	if (cb) {
		spin_lock_irqsave(&cb->async_lock, flags);
		if (!list_empty(&t->owner_node))
			list_del_init(&t->owner_node);
		t->owner_cb = NULL;
		spin_unlock_irqrestore(&cb->async_lock, flags);
	}

	timer_quiesce(t, true);
	atomic_dec(&stat_timers);
	timer_put(t);
}
EXPORT_SYMBOL_GPL(aegean_timer_destroy);

/* ==================== Managed Workqueue ==================== */

static void work_runner(struct work_struct *ws)
{
	struct aegean_work *w = container_of(ws, struct aegean_work, work);
	unsigned long flags;

	spin_lock_irqsave(&w->lock, flags);
	if (w->stopping) {
		spin_unlock_irqrestore(&w->lock, flags);
		return;
	}
	spin_unlock_irqrestore(&w->lock, flags);

	atomic64_inc(&w->runs);
	w->fn(w, w->priv);
}

struct aegean_work *aegean_work_create(struct aegean_handle *owner,
				       aegean_work_fn fn,
				       void *priv, u32 flags)
{
	struct aegean_work *w;
	unsigned long irqflags;

	if (!fn || (flags & ~AEGEAN_VALID_WQ_FLAGS))
		return ERR_PTR(-EINVAL);

	w = kzalloc(sizeof(*w), GFP_KERNEL);
	if (!w)
		return ERR_PTR(-ENOMEM);

	INIT_WORK(&w->work, work_runner);
	INIT_LIST_HEAD(&w->owner_node);
	refcount_set(&w->refcnt, 1);
	spin_lock_init(&w->lock);
	w->flags = flags;
	w->fn = fn;
	w->priv = priv;

	if (!IS_ERR_OR_NULL(owner) && owner->cb) {
		struct aegean_cb *cb = owner->cb;

		spin_lock_irqsave(&cb->async_lock, irqflags);
		if (cb->async_closing) {
			spin_unlock_irqrestore(&cb->async_lock, irqflags);
			kfree(w);
			return ERR_PTR(-ESHUTDOWN);
		}
		w->owner_cb = cb;
		list_add_tail(&w->owner_node, &cb->works);
		spin_unlock_irqrestore(&cb->async_lock, irqflags);
	}

	atomic_inc(&stat_works);
	return w;
}
EXPORT_SYMBOL_GPL(aegean_work_create);

int aegean_work_schedule(struct aegean_work *w)
{
	struct workqueue_struct *wq;
	unsigned long flags;
	bool queued;

	if (IS_ERR_OR_NULL(w))
		return -EINVAL;

	wq = (w->flags & AEGEAN_WQ_F_HIGHPRI) ? rt_wq_highpri : rt_wq_normal;

	spin_lock_irqsave(&w->lock, flags);
	if (w->stopping) {
		spin_unlock_irqrestore(&w->lock, flags);
		return -ESHUTDOWN;
	}
	queued = queue_work(wq, &w->work);
	spin_unlock_irqrestore(&w->lock, flags);
	return queued ? 1 : 0;
}
EXPORT_SYMBOL_GPL(aegean_work_schedule);

int aegean_work_schedule_on(struct aegean_work *w, int cpu)
{
	struct workqueue_struct *wq;
	unsigned long flags;
	bool queued;

	if (IS_ERR_OR_NULL(w))
		return -EINVAL;

	wq = (w->flags & AEGEAN_WQ_F_HIGHPRI) ? rt_wq_highpri : rt_wq_normal;

	spin_lock_irqsave(&w->lock, flags);
	if (w->stopping) {
		spin_unlock_irqrestore(&w->lock, flags);
		return -ESHUTDOWN;
	}
	queued = queue_work_on(cpu, wq, &w->work);
	spin_unlock_irqrestore(&w->lock, flags);
	return queued ? 1 : 0;
}
EXPORT_SYMBOL_GPL(aegean_work_schedule_on);

void aegean_work_flush(struct aegean_work *w)
{
	if (IS_ERR_OR_NULL(w))
		return;
	flush_work(&w->work);
}
EXPORT_SYMBOL_GPL(aegean_work_flush);

void aegean_work_destroy(struct aegean_work *w)
{
	struct aegean_cb *cb;
	unsigned long flags;

	if (IS_ERR_OR_NULL(w))
		return;

	cb = w->owner_cb;
	if (cb) {
		spin_lock_irqsave(&cb->async_lock, flags);
		if (!list_empty(&w->owner_node))
			list_del_init(&w->owner_node);
		w->owner_cb = NULL;
		spin_unlock_irqrestore(&cb->async_lock, flags);
	}

	spin_lock_irqsave(&w->lock, flags);
	w->stopping = true;
	spin_unlock_irqrestore(&w->lock, flags);

	cancel_work_sync(&w->work);
	atomic_dec(&stat_works);
	work_put(w);
}
EXPORT_SYMBOL_GPL(aegean_work_destroy);

/* ==================== Policy-bound auto-draining ==================== */

void aegean_async_drain_cb(struct aegean_cb *cb)
{
	LIST_HEAD(local_timers);
	LIST_HEAD(local_works);
	struct aegean_timer *t, *tn;
	struct aegean_work *w, *wn;
	unsigned long flags;

	if (!cb)
		return;

	spin_lock_irqsave(&cb->async_lock, flags);
	cb->async_closing = true;
	list_for_each_entry_safe(t, tn, &cb->timers, owner_node) {
		refcount_inc(&t->refcnt);
		list_move_tail(&t->owner_node, &local_timers);
		t->owner_cb = NULL;
	}
	list_for_each_entry_safe(w, wn, &cb->works, owner_node) {
		refcount_inc(&w->refcnt);
		list_move_tail(&w->owner_node, &local_works);
		w->owner_cb = NULL;
	}
	spin_unlock_irqrestore(&cb->async_lock, flags);

	list_for_each_entry_safe(t, tn, &local_timers, owner_node) {
		list_del_init(&t->owner_node);
		timer_quiesce(t, true);
		timer_put(t);
	}
	list_for_each_entry_safe(w, wn, &local_works, owner_node) {
		list_del_init(&w->owner_node);
		spin_lock_irqsave(&w->lock, flags);
		w->stopping = true;
		spin_unlock_irqrestore(&w->lock, flags);
		cancel_work_sync(&w->work);
		work_put(w);
	}
}

void aegean_async_counts(u32 *timers, u32 *works)
{
	if (timers)
		*timers = (u32)atomic_read(&stat_timers);
	if (works)
		*works = (u32)atomic_read(&stat_works);
}

void aegean_async_dump(struct seq_file *m)
{
	seq_printf(m, "[Managed Async]\n  active_timers=%d active_works=%d\n",
		   atomic_read(&stat_timers), atomic_read(&stat_works));
}

int aegean_async_init(void)
{
	rt_wq_normal = alloc_workqueue("aegean_rt_wq", WQ_UNBOUND, 0);
	if (!rt_wq_normal)
		return -ENOMEM;

	rt_wq_highpri = alloc_workqueue("aegean_rt_hiwq",
					WQ_UNBOUND | WQ_HIGHPRI, 0);
	if (!rt_wq_highpri) {
		destroy_workqueue(rt_wq_normal);
		rt_wq_normal = NULL;
		return -ENOMEM;
	}
	return 0;
}

void aegean_async_exit(void)
{
	if (rt_wq_highpri) {
		destroy_workqueue(rt_wq_highpri);
		rt_wq_highpri = NULL;
	}
	if (rt_wq_normal) {
		destroy_workqueue(rt_wq_normal);
		rt_wq_normal = NULL;
	}
}
