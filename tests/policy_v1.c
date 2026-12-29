// SPDX-License-Identifier: GPL-2.0
/*
 * Test Policy v1: exercises all three pillars of Minimal Aegean Runtime
 * (lifecycle, persistent mem, slab, obj_storage, K2U/U2K ringbuf, bound async).
 */
#define pr_fmt(fmt) "test_policy_v1: " fmt

#include <linux/init.h>
#include <linux/module.h>
#include <linux/sched.h>

#include "aegean_rt.h"
#include "test_common.h"

struct task_meta {
	u64 opens;
};

static struct aegean_handle      *g_handle;
static struct test_shared_state  *g_state;
static struct aegean_slab        *g_slab;
static struct aegean_obj_storage *g_obj_st;
static struct aegean_ringbuf     *g_rb_k2u;
static struct aegean_ringbuf     *g_rb_u2k;
static struct aegean_timer       *g_tmr_soft;
static struct aegean_timer       *g_tmr_sleep;
static struct aegean_work        *g_work;

static void task_meta_dtor(void *val, void *priv)
{
	struct test_shared_state *st = priv;

	if (st)
		atomic64_inc(&st->obj_dtor_calls);
}

static void u2k_consume_cb(const void *data, u32 len, void *ctx)
{
	if (len >= sizeof(struct test_u2k_cmd) && g_state) {
		const struct test_u2k_cmd *cmd = data;

		g_state->last_u2k_magic = cmd->magic;
		atomic64_inc(&g_state->u2k_cmds_received);
		aegean_rt_log("pol_v1", "received U2K magic=0x%llx",
			      cmd->magic);
	}
}

static enum aegean_timer_act soft_timer_cb(struct aegean_timer *t, void *priv)
{
	if (g_state)
		atomic64_inc(&g_state->softirq_timer_fires);
	if (g_work)
		aegean_work_schedule(g_work);
	return AEGEAN_TIMER_RESTART;
}

static enum aegean_timer_act sleep_timer_cb(struct aegean_timer *t, void *priv)
{
	if (g_state)
		atomic64_inc(&g_state->sleep_timer_fires);
	if (g_rb_u2k)
		aegean_rb_consume(g_rb_u2k, u2k_consume_cb, NULL, 16);
	return AEGEAN_TIMER_RESTART;
}

static void deferred_work_cb(struct aegean_work *w, void *priv)
{
	if (g_state)
		atomic64_inc(&g_state->work_runs);
}

static void v1_on_entry(u32 pid, u32 cpu, void *priv)
{
	struct task_meta *tm;
	void *obj;
	u64 seq;

	if (!g_state)
		return;

	seq = (u64)atomic64_inc_return(&g_state->v1_calls);

	/* Exercise softirq-safe per-CPU slab */
	obj = aegean_slab_alloc(g_slab);
	if (obj) {
		*(u64 *)obj = seq;
		aegean_slab_free(g_slab, obj);
		atomic64_inc(&g_state->slab_ops);
	}

	/* Exercise external task obj_storage (auto-purged on process exit) */
	tm = aegean_obj_storage_get(g_obj_st, current, true);
	if (tm)
		tm->opens++;

	/* Sample every 16th open into K2U zero-copy ringbuf */
	if (g_rb_k2u && (seq & 15ULL) == 1ULL) {
		struct test_event_rec ev = {
			.version = 1,
			.pid     = pid,
			.seq     = seq,
		};

		aegean_rb_submit(g_rb_k2u, &ev, sizeof(ev),
				 AEGEAN_RB_F_AUTO_WAKEUP);
	}
}

static const struct test_kp_ops v1_ops = {
	.on_entry = v1_on_entry,
};

static int __init policy_v1_init(void)
{
	struct test_kp_target tgt = { .symbol = "do_sys_openat2" };
	struct aegean_desc desc = {
		.name   = TEST_POLICY_NAME,
		.type   = TEST_HOOK_TYPE_KPROBE,
		.target = &tgt,
		.ops    = &v1_ops,
		.priv   = NULL,
	};
	bool reused = false;

	g_state = aegean_mem_acquire(TEST_MEM_NAME, sizeof(*g_state),
				     TEST_MEM_VER, &reused);
	if (!g_state)
		return -ENOMEM;
	g_state->active_version = 1;

	g_slab = aegean_slab_create("demo_slab", 64, 256, 32);
	if (IS_ERR(g_slab)) {
		aegean_mem_put(g_state);
		return PTR_ERR(g_slab);
	}

	g_obj_st = aegean_obj_storage_create("demo_task_obj", AEGEAN_OBJ_TASK,
					     sizeof(struct task_meta), 4096,
					     task_meta_dtor, g_state);
	if (IS_ERR(g_obj_st)) {
		aegean_slab_destroy(g_slab);
		aegean_mem_put(g_state);
		return PTR_ERR(g_obj_st);
	}

	g_rb_k2u = aegean_rb_create(TEST_RB_K2U_NAME, 16384, AEGEAN_RT_RB_K2U);
	if (IS_ERR(g_rb_k2u)) {
		aegean_obj_storage_destroy(g_obj_st);
		aegean_slab_destroy(g_slab);
		aegean_mem_put(g_state);
		return PTR_ERR(g_rb_k2u);
	}

	g_rb_u2k = aegean_rb_create(TEST_RB_U2K_NAME, 8192, AEGEAN_RT_RB_U2K);
	if (IS_ERR(g_rb_u2k)) {
		aegean_rb_destroy(g_rb_k2u);
		aegean_obj_storage_destroy(g_obj_st);
		aegean_slab_destroy(g_slab);
		aegean_mem_put(g_state);
		return PTR_ERR(g_rb_u2k);
	}

	g_handle = aegean_attach(&desc);
	if (IS_ERR(g_handle)) {
		int err = PTR_ERR(g_handle);

		aegean_rb_destroy(g_rb_u2k);
		aegean_rb_destroy(g_rb_k2u);
		aegean_obj_storage_destroy(g_obj_st);
		aegean_slab_destroy(g_slab);
		aegean_mem_put(g_state);
		return err;
	}

	g_work = aegean_work_create(g_handle, deferred_work_cb, NULL,
				    AEGEAN_WQ_F_NORMAL);
	g_tmr_soft = aegean_timer_create(g_handle, soft_timer_cb, NULL,
					 AEGEAN_TIMER_F_SOFTIRQ);
	g_tmr_sleep = aegean_timer_create(g_handle, sleep_timer_cb, NULL,
					  AEGEAN_TIMER_F_SLEEPABLE);

	if (!IS_ERR(g_tmr_soft))
		aegean_timer_start(g_tmr_soft, 20ULL * 1000 * 1000,
				   20ULL * 1000 * 1000);
	if (!IS_ERR(g_tmr_sleep))
		aegean_timer_start(g_tmr_sleep, 25ULL * 1000 * 1000,
				   25ULL * 1000 * 1000);

	aegean_rt_log("pol_v1", "started (mem_reused=%d)", reused);
	return 0;
}

static void __exit policy_v1_exit(void)
{
	/* Detach drains both callbacks and bound async timers/works */
	aegean_detach(g_handle);

	if (!IS_ERR_OR_NULL(g_tmr_soft))
		aegean_timer_destroy(g_tmr_soft);
	if (!IS_ERR_OR_NULL(g_tmr_sleep))
		aegean_timer_destroy(g_tmr_sleep);
	if (!IS_ERR_OR_NULL(g_work))
		aegean_work_destroy(g_work);

	aegean_rb_destroy(g_rb_u2k);
	aegean_rb_destroy(g_rb_k2u);
	aegean_obj_storage_destroy(g_obj_st);
	aegean_slab_destroy(g_slab);
	aegean_mem_put(g_state);
	aegean_rt_log("pol_v1", "stopped cleanly");
}

module_init(policy_v1_init);
module_exit(policy_v1_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Test Policy v1 for Minimal Aegean Runtime");
