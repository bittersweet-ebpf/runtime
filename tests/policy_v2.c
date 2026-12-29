// SPDX-License-Identifier: GPL-2.0
/*
 * Test Policy v2: live-swaps Policy v1 on the exact same attachment point
 * without dropping the underlying hook, reusing warm persistent memory.
 */
#define pr_fmt(fmt) "test_policy_v2: " fmt

#include <linux/init.h>
#include <linux/module.h>

#include "aegean_rt.h"
#include "test_common.h"

static struct aegean_handle     *g_handle;
static struct test_shared_state *g_state;

static void v2_on_entry(u32 pid, u32 cpu, void *priv)
{
	if (g_state)
		atomic64_inc(&g_state->v2_calls);
}

static const struct test_kp_ops v2_ops = {
	.on_entry = v2_on_entry,
};

static int __init policy_v2_init(void)
{
	struct test_kp_target tgt = { .symbol = "do_sys_openat2" };
	struct aegean_desc desc = {
		.name   = TEST_POLICY_NAME,
		.type   = TEST_HOOK_TYPE_KPROBE,
		.target = &tgt,
		.ops    = &v2_ops,
		.priv   = NULL,
	};
	bool reused = false;

	g_state = aegean_mem_acquire(TEST_MEM_NAME, sizeof(*g_state),
				     TEST_MEM_VER, &reused);
	if (!g_state)
		return -ENOMEM;

	g_state->reused_on_v2 = reused ? 1U : 0U;
	g_state->active_version = 2;

	g_handle = aegean_attach(&desc);
	if (IS_ERR(g_handle)) {
		int err = PTR_ERR(g_handle);

		aegean_mem_put(g_state);
		return err;
	}

	aegean_rt_log("pol_v2", "live-swapped in (mem_reused=%d, prior_v1=%lld)",
		      reused, atomic64_read(&g_state->v1_calls));
	return 0;
}

static void __exit policy_v2_exit(void)
{
	aegean_detach(g_handle);
	aegean_mem_put(g_state);
	aegean_rt_log("pol_v2", "stopped cleanly");
}

module_init(policy_v2_init);
module_exit(policy_v2_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Test Policy v2 (live-swap) for Minimal Aegean Runtime");
