// SPDX-License-Identifier: GPL-2.0
/* Kernel policy for the user-domain uprobe fallback. */
#define pr_fmt(fmt) "user_kpolicy: " fmt

#include <linux/atomic.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/ptrace.h>
#include <linux/string.h>

#include "aegean_rt.h"
#include "hooks/user.h"

#define USER_TEST_MEM	"user_hook_hits"
#define USER_TEST_VER	1U

struct user_hit_state {
	atomic64_t entry_hits;
	atomic64_t ret_hits;
	u64        last_di;
	u64        last_ret;
};

static char *target_path;
module_param(target_path, charp, 0444);
MODULE_PARM_DESC(target_path, "Absolute path to the userspace test binary");

static struct aegean_handle *g_handle;
static struct user_hit_state *g_state;

static void on_entry(struct pt_regs *regs, void *priv)
{
	(void)priv;
	if (!g_state)
		return;
	atomic64_inc(&g_state->entry_hits);
	g_state->last_di = regs->di;
}

static void on_ret(struct pt_regs *regs, unsigned long retval, void *priv)
{
	(void)regs;
	(void)priv;
	if (!g_state)
		return;
	atomic64_inc(&g_state->ret_hits);
	g_state->last_ret = retval;
}

static const struct aegean_user_uprobe_ops ops = {
	.on_entry = on_entry,
	.on_ret   = on_ret,
};

static int __init kpolicy_init(void)
{
	struct aegean_user_uprobe_target tgt;
	struct aegean_desc desc;
	bool reused = false;

	if (!target_path || !target_path[0])
		return -EINVAL;

	g_state = aegean_mem_acquire(USER_TEST_MEM, sizeof(*g_state),
				     USER_TEST_VER, &reused);
	if (!g_state)
		return -ENOMEM;
	if (!reused) {
		atomic64_set(&g_state->entry_hits, 0);
		atomic64_set(&g_state->ret_hits, 0);
	}

	memset(&tgt, 0, sizeof(tgt));
	tgt.path = target_path;
	tgt.symbol = "user_hook_target";
	tgt.uretprobe = true;

	memset(&desc, 0, sizeof(desc));
	desc.name = "user_hook_test";
	desc.type = AEGEAN_HOOK_USER_UPROBE;
	desc.target = &tgt;
	desc.ops = &ops;

	g_handle = aegean_attach(&desc);
	if (IS_ERR(g_handle)) {
		int err = PTR_ERR(g_handle);

		aegean_mem_put(g_state);
		return err;
	}
	pr_info("attached to %s\n", target_path);
	return 0;
}

static void __exit kpolicy_exit(void)
{
	aegean_detach(g_handle);
	aegean_mem_put(g_state);
}

module_init(kpolicy_init);
module_exit(kpolicy_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Kernel policy for Aegean user-domain uprobe tests");
