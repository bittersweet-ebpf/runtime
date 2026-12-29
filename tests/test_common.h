/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _AEGEAN_RT_TEST_COMMON_H_
#define _AEGEAN_RT_TEST_COMMON_H_

#include <linux/atomic.h>
#include <linux/types.h>

#define TEST_HOOK_TYPE_KPROBE	1U
#define TEST_POLICY_NAME	"demo_open"
#define TEST_MEM_NAME		"demo_shared_mem"
#define TEST_MEM_VER		1U
#define TEST_RB_K2U_NAME	"demo_events_k2u"
#define TEST_RB_U2K_NAME	"demo_cmds_u2k"

struct test_kp_target {
	const char *symbol;
};

struct test_kp_ops {
	void (*on_entry)(u32 pid, u32 cpu, void *priv);
};

/* Shared persistent memory reused across v1 -> v2 live swap */
struct test_shared_state {
	u32        active_version;
	u32        reused_on_v2;
	atomic64_t v1_calls;
	atomic64_t v2_calls;
	atomic64_t softirq_timer_fires;
	atomic64_t sleep_timer_fires;
	atomic64_t work_runs;
	atomic64_t slab_ops;
	atomic64_t obj_dtor_calls;
	atomic64_t u2k_cmds_received;
	u64        last_u2k_magic;
};

struct test_event_rec {
	u32 version;
	u32 pid;
	u64 seq;
};

struct test_u2k_cmd {
	u64 magic;
};

#endif /* _AEGEAN_RT_TEST_COMMON_H_ */
