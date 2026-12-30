// SPDX-License-Identifier: GPL-2.0
/*
 * aegean_hook_trace.ko — official `trace` domain backend.
 *
 * Installs kprobe, kretprobe and tracepoint consumers through exported
 * kernel APIs and dispatches hits through aegean_enter()/aegean_exit().
 */
#define pr_fmt(fmt) "aegean_hook_trace: " fmt

#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/ptrace.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/tracepoint.h>

#include "aegean_rt.h"
#include "hooks/trace.h"

struct trace_priv {
	struct aegean_point *pt;
	u32                  kind;
	struct kprobe        kp;
	struct kretprobe     krp;
	struct tracepoint   *tp;
	char                 symbol[128];
	char                 tp_name[64];
};

struct tp_lookup {
	const char       *name;
	struct tracepoint *tp;
};

static void lookup_tp(struct tracepoint *tp, void *priv)
{
	struct tp_lookup *lk = priv;

	if (!lk->tp && tp->name && strcmp(tp->name, lk->name) == 0)
		lk->tp = tp;
}

static void dispatch_event(struct trace_priv *bp, struct pt_regs *regs)
{
	struct aegean_cb *cb;

	rcu_read_lock();
	cb = aegean_enter(bp->pt);
	if (cb) {
		const struct aegean_trace_ops *ops = aegean_cb_ops(cb);

		if (ops && ops->on_event)
			ops->on_event(regs, aegean_cb_priv(cb));
		aegean_exit(cb);
	}
	rcu_read_unlock();
}

static void dispatch_ret(struct trace_priv *bp, struct pt_regs *regs,
			 unsigned long retval)
{
	struct aegean_cb *cb;

	rcu_read_lock();
	cb = aegean_enter(bp->pt);
	if (cb) {
		const struct aegean_trace_ops *ops = aegean_cb_ops(cb);

		if (ops && ops->on_ret)
			ops->on_ret(regs, retval, aegean_cb_priv(cb));
		else if (ops && ops->on_event)
			ops->on_event(regs, aegean_cb_priv(cb));
		aegean_exit(cb);
	}
	rcu_read_unlock();
}

static int kp_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct trace_priv *bp = container_of(p, struct trace_priv, kp);

	dispatch_event(bp, regs);
	return 0;
}

static int krp_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct trace_priv *bp = container_of(get_kretprobe(ri),
					     struct trace_priv, krp);

	dispatch_event(bp, regs);
	return 0;
}

static int krp_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct trace_priv *bp = container_of(get_kretprobe(ri),
					     struct trace_priv, krp);

	dispatch_ret(bp, regs, regs_return_value(regs));
	return 0;
}

static void tp_sys_enter(void *data, struct pt_regs *regs, long id)
{
	(void)id;
	dispatch_event(data, regs);
}

static void tp_sys_exit(void *data, struct pt_regs *regs, long ret)
{
	dispatch_ret(data, regs, (unsigned long)ret);
}

static void tp_generic(void *data, void *probe, void *regs)
{
	(void)probe;
	dispatch_event(data, regs);
}

static int attach_kprobe(struct trace_priv *bp, bool retprobe)
{
	int err;

	if (retprobe) {
		bp->krp.kp.symbol_name = bp->symbol;
		bp->krp.entry_handler = krp_entry;
		bp->krp.handler = krp_ret;
		bp->krp.maxactive = 64;
		err = register_kretprobe(&bp->krp);
	} else {
		bp->kp.symbol_name = bp->symbol;
		bp->kp.pre_handler = kp_pre;
		err = register_kprobe(&bp->kp);
	}
	return err;
}

static int attach_tracepoint(struct trace_priv *bp)
{
	struct tp_lookup lk = {
		.name = bp->tp_name,
	};
	void *probe;
	int err;

	for_each_kernel_tracepoint(lookup_tp, &lk);
	if (!lk.tp)
		return -ENOENT;
	bp->tp = lk.tp;

	if (strcmp(bp->tp_name, "sys_enter") == 0)
		probe = tp_sys_enter;
	else if (strcmp(bp->tp_name, "sys_exit") == 0)
		probe = tp_sys_exit;
	else
		probe = tp_generic;

	err = tracepoint_probe_register_prio(bp->tp, probe, bp, 0);
	if (err)
		bp->tp = NULL;
	return err;
}

static int trace_attach(struct aegean_point *pt, const struct aegean_desc *desc)
{
	const struct aegean_trace_target *tgt = desc->target;
	struct trace_priv *bp;
	int err;

	if (!tgt)
		return -EINVAL;

	bp = kzalloc(sizeof(*bp), GFP_KERNEL);
	if (!bp)
		return -ENOMEM;
	bp->pt = pt;
	bp->kind = tgt->kind;

	switch (tgt->kind) {
	case AEGEAN_TRACE_KPROBE:
	case AEGEAN_TRACE_KRETPROBE:
		if (!tgt->symbol || !tgt->symbol[0]) {
			err = -EINVAL;
			goto err_free;
		}
		strscpy(bp->symbol, tgt->symbol, sizeof(bp->symbol));
		err = attach_kprobe(bp, tgt->kind == AEGEAN_TRACE_KRETPROBE);
		break;
	case AEGEAN_TRACE_TRACEPOINT:
		if (!tgt->tp_name || !tgt->tp_name[0]) {
			err = -EINVAL;
			goto err_free;
		}
		strscpy(bp->tp_name, tgt->tp_name, sizeof(bp->tp_name));
		err = attach_tracepoint(bp);
		break;
	default:
		err = -EINVAL;
		goto err_free;
	}
	if (err)
		goto err_free;

	aegean_point_set_priv(pt, bp);
	pr_info("attached '%s' kind=%u symbol=%s tp=%s\n",
		aegean_point_name(pt), bp->kind, bp->symbol, bp->tp_name);
	return 0;

err_free:
	kfree(bp);
	return err;
}

static void trace_detach(struct aegean_point *pt)
{
	struct trace_priv *bp = aegean_point_get_priv(pt);

	if (!bp)
		return;
	aegean_point_set_priv(pt, NULL);

	switch (bp->kind) {
	case AEGEAN_TRACE_KPROBE:
		unregister_kprobe(&bp->kp);
		break;
	case AEGEAN_TRACE_KRETPROBE:
		unregister_kretprobe(&bp->krp);
		break;
	case AEGEAN_TRACE_TRACEPOINT:
		if (bp->tp) {
			void *probe;

			if (strcmp(bp->tp_name, "sys_enter") == 0)
				probe = tp_sys_enter;
			else if (strcmp(bp->tp_name, "sys_exit") == 0)
				probe = tp_sys_exit;
			else
				probe = tp_generic;
			tracepoint_probe_unregister(bp->tp, probe, bp);
			tracepoint_synchronize_unregister();
		}
		break;
	}
	synchronize_rcu();
	kfree(bp);
}

static bool trace_matches(const struct aegean_point *pt,
			  const struct aegean_desc *desc)
{
	const struct trace_priv *bp = aegean_point_get_priv(pt);
	const struct aegean_trace_target *tgt = desc->target;

	if (!bp || !tgt || bp->kind != tgt->kind)
		return false;
	if (tgt->kind == AEGEAN_TRACE_TRACEPOINT)
		return tgt->tp_name && strcmp(bp->tp_name, tgt->tp_name) == 0;
	return tgt->symbol && strcmp(bp->symbol, tgt->symbol) == 0;
}

static const struct aegean_backend trace_backend = {
	.owner   = THIS_MODULE,
	.type    = AEGEAN_HOOK_TRACE,
	.name    = "trace",
	.attach  = trace_attach,
	.detach  = trace_detach,
	.matches = trace_matches,
};

static int __init trace_hook_init(void)
{
	return aegean_backend_register(&trace_backend);
}

static void __exit trace_hook_exit(void)
{
	aegean_backend_unregister(AEGEAN_HOOK_TRACE);
}

module_init(trace_hook_init);
module_exit(trace_hook_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Aegean Project");
MODULE_DESCRIPTION("Aegean official trace-domain hook backend");
