// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "trace_kpolicy: " fmt

#include <linux/atomic.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/ptrace.h>
#include <linux/string.h>

#include "aegean_rt.h"
#include "hooks/trace.h"

#define TRACE_TEST_MEM	"trace_hook_hits"
#define TRACE_TEST_VER	1U

struct trace_hit_state {
	atomic64_t kp_hits;
	atomic64_t krp_hits;
	atomic64_t tp_hits;
};

static struct aegean_handle *g_kp;
static struct aegean_handle *g_krp;
static struct aegean_handle *g_tp;
static struct trace_hit_state *g_state;

static void on_kp(struct pt_regs *regs, void *priv)
{
	(void)regs;
	(void)priv;
	if (g_state)
		atomic64_inc(&g_state->kp_hits);
}

static void on_krp_ret(struct pt_regs *regs, unsigned long retval, void *priv)
{
	(void)regs;
	(void)retval;
	(void)priv;
	if (g_state)
		atomic64_inc(&g_state->krp_hits);
}

static void on_tp(struct pt_regs *regs, void *priv)
{
	(void)regs;
	(void)priv;
	if (g_state)
		atomic64_inc(&g_state->tp_hits);
}

static const struct aegean_trace_ops kp_ops = { .on_event = on_kp };
static const struct aegean_trace_ops krp_ops = { .on_ret = on_krp_ret };
static const struct aegean_trace_ops tp_ops = { .on_event = on_tp };

static int attach_one(struct aegean_handle **out, const char *name,
		      const struct aegean_trace_target *tgt,
		      const struct aegean_trace_ops *ops)
{
	struct aegean_desc desc;

	memset(&desc, 0, sizeof(desc));
	desc.name = name;
	desc.type = AEGEAN_HOOK_TRACE;
	desc.target = tgt;
	desc.ops = ops;
	*out = aegean_attach(&desc);
	return *out ? 0 : -EINVAL;
}

static int __init kpolicy_init(void)
{
	struct aegean_trace_target kp = {
		.kind = AEGEAN_TRACE_KPROBE,
		.symbol = "__x64_sys_write",
	};
	struct aegean_trace_target krp = {
		.kind = AEGEAN_TRACE_KRETPROBE,
		.symbol = "__x64_sys_write",
	};
	struct aegean_trace_target tp = {
		.kind = AEGEAN_TRACE_TRACEPOINT,
		.tp_name = "sys_enter",
	};
	bool reused = false;
	int err;

	g_state = aegean_mem_acquire(TRACE_TEST_MEM, sizeof(*g_state),
				     TRACE_TEST_VER, &reused);
	if (!g_state)
		return -ENOMEM;
	if (!reused) {
		atomic64_set(&g_state->kp_hits, 0);
		atomic64_set(&g_state->krp_hits, 0);
		atomic64_set(&g_state->tp_hits, 0);
	}

	err = attach_one(&g_kp, "trace_test_kp", &kp, &kp_ops);
	if (err)
		goto err_mem;
	err = attach_one(&g_krp, "trace_test_krp", &krp, &krp_ops);
	if (err)
		goto err_kp;
	err = attach_one(&g_tp, "trace_test_tp", &tp, &tp_ops);
	if (err)
		goto err_krp;
	return 0;

err_krp:
	aegean_detach(g_krp);
err_kp:
	aegean_detach(g_kp);
err_mem:
	aegean_mem_put(g_state);
	return err;
}

static void __exit kpolicy_exit(void)
{
	if (g_tp)
		aegean_detach(g_tp);
	if (g_krp)
		aegean_detach(g_krp);
	if (g_kp)
		aegean_detach(g_kp);
	if (g_state)
		aegean_mem_put(g_state);
}

module_init(kpolicy_init);
module_exit(kpolicy_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Aegean Project");
MODULE_DESCRIPTION("Aegean trace-domain test policy");
