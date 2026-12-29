/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Minimal Aegean Core Runtime public kernel ABI (v1).
 *
 * Three pillars on unmodified Linux (zero eBPF dependency):
 *  1. Policy Lifecycle: lock-free single-pointer live swap & percpu_ref drain
 *  2. External State & IPC: persistent mem, external obj_storage, slab, ringbuf
 *  3. Fault Isolation: policy-bound async timer/work & FD-bound auto-detach
 */
#ifndef _AEGEAN_RT_H_
#define _AEGEAN_RT_H_

#include <linux/module.h>
#include <linux/percpu-refcount.h>
#include <linux/rcupdate.h>
#include <linux/types.h>
#include "aegean_rt_uapi.h"

#define AEGEAN_RT_ABI_VERSION		1U
#define AEGEAN_RT_HOOK_TYPE_MAX		32U

struct aegean_point;
struct aegean_handle;
struct aegean_cb;
struct seq_file;

/* ==================== 1. Policy Lifecycle API ==================== */

/*
 * Policy attachment descriptor.
 *  - name:   unique logical name of the attachment point (same name = live swap)
 *  - type:   hook backend type ID (1..AEGEAN_RT_HOOK_TYPE_MAX-1)
 *  - target: backend-specific target descriptor (e.g., port, symbol, path)
 *  - ops:    backend-specific policy callback pointer or ops table
 *  - priv:   opaque policy private context
 */
struct aegean_desc {
	const char *name;
	u32         type;
	const void *target;
	const void *ops;
	void       *priv;
};

struct aegean_handle *aegean_attach(const struct aegean_desc *desc);
void aegean_detach(struct aegean_handle *h);

/* ==================== 2. Hook Backend Integration API ==================== */

struct aegean_backend {
	struct module *owner;
	u32            type;
	const char    *name;
	int  (*attach)(struct aegean_point *pt, const struct aegean_desc *desc);
	void (*detach)(struct aegean_point *pt);
	bool (*matches)(const struct aegean_point *pt,
			const struct aegean_desc *desc);
	void (*dump)(struct seq_file *m);
};

int  aegean_backend_register(const struct aegean_backend *b);
void aegean_backend_unregister(u32 type);

/* Per-point private storage owned by the backend */
void  aegean_point_set_priv(struct aegean_point *pt, void *priv);
void *aegean_point_get_priv(const struct aegean_point *pt);
const char *aegean_point_name(const struct aegean_point *pt);

/*
 * Minimal lock-free hot-path primitives (caller must hold rcu_read_lock()).
 *  - aegean_enter(): fetch active policy pointer and take live percpu_ref
 *  - aegean_exit():  release percpu_ref
 */
struct aegean_cb *aegean_enter(struct aegean_point *pt);
void aegean_exit(struct aegean_cb *cb);

const void *aegean_cb_ops(const struct aegean_cb *cb);
void       *aegean_cb_priv(const struct aegean_cb *cb);

/* ==================== 3. Fault Isolation: Managed Async ==================== */

enum aegean_timer_act {
	AEGEAN_TIMER_NORESTART = 0,
	AEGEAN_TIMER_RESTART = 1,
};

#define AEGEAN_TIMER_F_SOFTIRQ		0x00U
#define AEGEAN_TIMER_F_SLEEPABLE	0x01U

struct aegean_timer;
typedef enum aegean_timer_act (*aegean_timer_fn)(struct aegean_timer *timer,
						 void *priv);

struct aegean_timer *aegean_timer_create(struct aegean_handle *owner,
					 aegean_timer_fn fn,
					 void *priv, u32 flags);
int  aegean_timer_start(struct aegean_timer *timer, u64 delay_ns,
			u64 interval_ns);
void aegean_timer_stop(struct aegean_timer *timer);
void aegean_timer_destroy(struct aegean_timer *timer);

#define AEGEAN_WQ_F_NORMAL		0x00U
#define AEGEAN_WQ_F_HIGHPRI		0x01U

struct aegean_work;
typedef void (*aegean_work_fn)(struct aegean_work *work, void *priv);

struct aegean_work *aegean_work_create(struct aegean_handle *owner,
				       aegean_work_fn fn,
				       void *priv, u32 flags);
int  aegean_work_schedule(struct aegean_work *work);
int  aegean_work_schedule_on(struct aegean_work *work, int cpu);
void aegean_work_flush(struct aegean_work *work);
void aegean_work_destroy(struct aegean_work *work);

/* ==================== 4. External State & Zero-Copy IPC ==================== */

/* 4.1 Named persistent mmap-able memory */
void *aegean_mem_acquire(const char *name, size_t size, u32 layout_ver,
			 bool *reused);
void  aegean_mem_put(void *addr);
int   aegean_mem_destroy(const char *name);

/* 4.2 Softirq-safe bounded per-CPU slab */
struct aegean_slab;

struct aegean_slab *aegean_slab_create(const char *name, size_t obj_size,
				       u32 max_objs, u32 pcpu_cache);
void *aegean_slab_alloc(struct aegean_slab *slab);
void  aegean_slab_free(struct aegean_slab *slab, void *obj);
void  aegean_slab_destroy(struct aegean_slab *slab);

/* 4.3 Bidirectional zero-copy RingBuf */
#define AEGEAN_RB_F_AUTO_WAKEUP		0x00U
#define AEGEAN_RB_F_FORCE_WAKEUP	0x01U
#define AEGEAN_RB_F_NO_WAKEUP		0x02U

struct aegean_ringbuf;

struct aegean_ringbuf *aegean_rb_create(const char *name, u32 data_size,
					u32 direction);
int  aegean_rb_submit(struct aegean_ringbuf *rb, const void *data, u32 len,
		      u32 flags);
typedef void (*aegean_rb_consume_fn)(const void *data, u32 len, void *ctx);
int  aegean_rb_consume(struct aegean_ringbuf *rb, aegean_rb_consume_fn fn,
		       void *ctx, u32 max_records);
void aegean_rb_destroy(struct aegean_ringbuf *rb);

/* 4.4 External object-local storage with lazy destructor probes */
enum aegean_obj_type {
	AEGEAN_OBJ_TASK = 1,
	AEGEAN_OBJ_SK = 2,
	AEGEAN_OBJ_INODE = 3,
	AEGEAN_OBJ_CGRP = 4,
	AEGEAN_OBJ_TYPE_MAX = 5,
};

struct aegean_obj_storage;
typedef void (*aegean_obj_dtor_fn)(void *val, void *priv);

struct aegean_obj_storage *
aegean_obj_storage_create(const char *name, enum aegean_obj_type type,
			  size_t value_size, u32 max_entries,
			  aegean_obj_dtor_fn dtor, void *dtor_priv);
void *aegean_obj_storage_get(struct aegean_obj_storage *st,
			     const void *obj_ptr, bool create);
int   aegean_obj_storage_del(struct aegean_obj_storage *st,
			     const void *obj_ptr);
void  aegean_obj_storage_destroy(struct aegean_obj_storage *st);

/* ==================== 5. Structured Runtime Log Stream ==================== */

__printf(2, 3)
void aegean_rt_log(const char *tag, const char *fmt, ...);

#endif /* _AEGEAN_RT_H_ */
