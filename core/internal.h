/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _AEGEAN_RT_INTERNAL_H_
#define _AEGEAN_RT_INTERNAL_H_

#include <linux/atomic.h>
#include <linux/completion.h>
#include <linux/list.h>
#include <linux/percpu-refcount.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/seq_file.h>
#include <linux/spinlock.h>
#include "aegean_rt.h"

struct aegean_cb {
	struct percpu_ref  ref;
	struct completion  drained;
	bool               killed;
	bool               superseded;
	const void        *ops;
	void              *priv;

	/* Policy-bound managed async items */
	spinlock_t         async_lock;
	bool               async_closing;
	struct list_head   timers;
	struct list_head   works;
};

struct aegean_point {
	struct list_head             list;
	struct rcu_head              rcu;
	refcount_t                   refcnt;
	char                         name[AEGEAN_RT_NAME_MAX];
	u32                          type;
	const struct aegean_backend *backend;
	void                        *backend_priv;
	bool                         backend_attached;
	struct aegean_cb __rcu      *active_cb;
	u64 __percpu                *invocations;
	atomic64_t                   replacements;
};

struct aegean_handle {
	struct aegean_point *pt;
	struct aegean_cb    *cb;
};

/* Lifecycle (lifecycle.c) */
int  aegean_lifecycle_init(void);
void aegean_lifecycle_exit(void);
int  aegean_point_verify(const char *name);
int  aegean_point_detach_by_name(const char *name, bool from_fd_link);
void aegean_point_detach_all(void);
void aegean_lifecycle_fill_stats(struct aegean_rt_stats *st);
void aegean_lifecycle_dump(struct seq_file *m);

/* Managed async (async.c) */
int  aegean_async_init(void);
void aegean_async_exit(void);
void aegean_async_drain_cb(struct aegean_cb *cb);
void aegean_async_counts(u32 *timers, u32 *works);
void aegean_async_dump(struct seq_file *m);

/* External state modules */
int  aegean_mem_init(void);
void aegean_mem_exit(void);
u32  aegean_mem_count(void);
void aegean_mem_dump(struct seq_file *m);
int  aegean_mem_open_fd(const char *name, struct aegean_rt_open_mem *out);

int  aegean_slab_init(void);
void aegean_slab_exit(void);
u32  aegean_slab_count(void);
void aegean_slab_dump(struct seq_file *m);

int  aegean_rb_init(void);
void aegean_rb_exit(void);
u32  aegean_rb_count(void);
void aegean_rb_dump(struct seq_file *m);
int  aegean_rb_open_fd(const char *name, struct aegean_rt_open_rb *out);

int  aegean_obj_storage_init(void);
void aegean_obj_storage_exit(void);
u32  aegean_obj_storage_count(void);
void aegean_obj_storage_dump(struct seq_file *m);

/* Control plane & log stream (ctl.c) */
int  aegean_ctl_init(void);
void aegean_ctl_exit(void);
u32  aegean_ctl_link_count(void);
void aegean_ctl_dump(struct seq_file *m);

#endif /* _AEGEAN_RT_INTERNAL_H_ */
