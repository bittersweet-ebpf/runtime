// SPDX-License-Identifier: GPL-2.0
/*
 * Minimal demo hook backend (kprobe) showcasing the 3-callback Backend API
 * and 2-primitive hot-path dispatch (aegean_enter / aegean_exit).
 */
#define pr_fmt(fmt) "test_hook_demo: " fmt

#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/smp.h>
#include <linux/string.h>

#include "aegean_rt.h"
#include "test_common.h"

struct kp_backend_priv {
	struct kprobe        kp;
	struct aegean_point *pt;
	char                 symbol[64];
};

static int demo_kp_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	struct kp_backend_priv *bp = container_of(p, struct kp_backend_priv, kp);
	struct aegean_cb *cb;

	rcu_read_lock();
	cb = aegean_enter(bp->pt);
	if (cb) {
		const struct test_kp_ops *ops = aegean_cb_ops(cb);

		if (ops && ops->on_entry)
			ops->on_entry(task_pid_nr(current),
				      raw_smp_processor_id(),
				      aegean_cb_priv(cb));
		aegean_exit(cb);
	}
	rcu_read_unlock();
	return 0;
}

static int demo_attach(struct aegean_point *pt, const struct aegean_desc *desc)
{
	const struct test_kp_target *tgt = desc->target;
	struct kp_backend_priv *bp;
	int err;

	if (!tgt || !tgt->symbol || !tgt->symbol[0])
		return -EINVAL;

	bp = kzalloc(sizeof(*bp), GFP_KERNEL);
	if (!bp)
		return -ENOMEM;

	strscpy(bp->symbol, tgt->symbol, sizeof(bp->symbol));
	bp->pt = pt;
	bp->kp.symbol_name = bp->symbol;
	bp->kp.pre_handler = demo_kp_pre_handler;

	err = register_kprobe(&bp->kp);
	if (err) {
		kfree(bp);
		return err;
	}

	aegean_point_set_priv(pt, bp);
	return 0;
}

static void demo_detach(struct aegean_point *pt)
{
	struct kp_backend_priv *bp = aegean_point_get_priv(pt);

	if (!bp)
		return;
	aegean_point_set_priv(pt, NULL);
	unregister_kprobe(&bp->kp);
	synchronize_rcu();
	kfree(bp);
}

static bool demo_matches(const struct aegean_point *pt,
			 const struct aegean_desc *desc)
{
	const struct kp_backend_priv *bp = aegean_point_get_priv(pt);
	const struct test_kp_target *tgt = desc->target;

	return bp && tgt && tgt->symbol && !strcmp(bp->symbol, tgt->symbol);
}

static const struct aegean_backend demo_backend = {
	.owner   = THIS_MODULE,
	.type    = TEST_HOOK_TYPE_KPROBE,
	.name    = "demo_kprobe",
	.attach  = demo_attach,
	.detach  = demo_detach,
	.matches = demo_matches,
};

static int __init demo_hook_init(void)
{
	return aegean_backend_register(&demo_backend);
}

static void __exit demo_hook_exit(void)
{
	aegean_backend_unregister(TEST_HOOK_TYPE_KPROBE);
}

module_init(demo_hook_init);
module_exit(demo_hook_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Demo kprobe hook backend for Minimal Aegean Runtime");
