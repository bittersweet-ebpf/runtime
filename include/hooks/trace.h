/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Official `trace` domain hook ABI.
 *
 * Owns kernel-side code and static events:
 *   - kprobe / kretprobe on exported or kallsyms-visible kernel functions
 *   - tracepoint probes registered through exported tracepoint APIs
 *
 * Userspace process entries stay in the `user` domain. Policy authors
 * include this header only. Backend registration stays inside the runtime.
 * Core currently accepts type IDs 1..31, so this domain uses a fixed ID
 * until the core switches to AEGEAN_HOOK_ID().
 */
#ifndef _AEGEAN_HOOK_TRACE_H_
#define _AEGEAN_HOOK_TRACE_H_

#ifdef __KERNEL__
#include <linux/types.h>
struct pt_regs;

#define AEGEAN_HOOK_TRACE		17U

enum aegean_trace_kind {
	AEGEAN_TRACE_KPROBE = 1,
	AEGEAN_TRACE_KRETPROBE = 2,
	AEGEAN_TRACE_TRACEPOINT = 3,
};

struct aegean_trace_target {
	u32         kind;
	const char *symbol;   /* kprobe/kretprobe function name */
	const char *tp_name;  /* tracepoint name, e.g. "sys_enter" */
};

struct aegean_trace_ops {
	/* Process or atomic context. Do not sleep. */
	void (*on_event)(struct pt_regs *regs, void *priv);
	void (*on_ret)(struct pt_regs *regs, unsigned long retval, void *priv);
};

#endif /* __KERNEL__ */

#endif /* _AEGEAN_HOOK_TRACE_H_ */
