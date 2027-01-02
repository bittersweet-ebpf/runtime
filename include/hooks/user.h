/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Official `user` domain hook ABI.
 *
 * Owns userspace process code entries keyed by (inode, file offset):
 *   - fast path: in-process 5-byte jmp trampoline (libaegean_hook_user.so)
 *   - fallback:  kernel uprobe_register (aegean_hook_user.ko)
 *
 * Policy authors include this header only. Backend registration stays inside
 * the runtime. Core currently accepts type IDs 1..31, so this domain uses
 * fixed IDs in that range until the core switches to AEGEAN_HOOK_ID().
 */
#ifndef _AEGEAN_HOOK_USER_H_
#define _AEGEAN_HOOK_USER_H_

#ifdef __KERNEL__
#include <linux/ptrace.h>
#include <linux/types.h>
#else
#include <stddef.h>
#include <stdint.h>
#endif

#define AEGEAN_HOOK_USER_UPROBE		16U

/* ==================== Userspace policy ABI ==================== */

#ifndef __KERNEL__

typedef void (*aegean_user_entry_fn)(uint64_t a0, uint64_t a1, uint64_t a2,
				     uint64_t a3, uint64_t a4, uint64_t a5);
typedef void (*aegean_user_exit_fn)(uint64_t ret);

struct aegean_user_probe {
	const char             *symbol;   /* function in the main executable */
	aegean_user_entry_fn    on_entry; /* may be NULL if on_exit is set */
	aegean_user_exit_fn     on_exit;  /* optional uretprobe */
};

struct aegean_user_policy {
	const char                      *name;
	const char                      *shm_name; /* optional aegean_mem name */
	int  (*on_init)(void *shm, size_t shm_size);
	void (*on_fini)(void);
	const struct aegean_user_probe  *probes;
	uint32_t                         nr_probes;
};

/*
 * Userspace policy .so must export:
 *   const struct aegean_user_policy aegean_user_policy;
 *
 * Load with:
 *   LD_PRELOAD=libaegean_hook_user.so AEGEAN_USER_POLICY=/path/policy.so
 *
 * Optional shared memory:
 *   AEGEAN_MEM_FD=<inherited mmap fd>
 *   or, if /dev/aegean_rt is accessible, shm_name is opened via OPEN_MEM.
 *
 * Hot path: SysV args stay in registers; no pt_regs, no VM.
 * Callback slots are pointer-sized and may be swapped without rewriting .text.
 */
int aegean_user_swap_policy(const struct aegean_user_policy *next);

#endif /* !__KERNEL__ */

/* ==================== Kernel policy ABI (uprobe fallback) ==================== */

#ifdef __KERNEL__

struct aegean_user_uprobe_target {
	const char *path;    /* absolute path to ELF file */
	const char *symbol;  /* used when offset == 0 */
	loff_t      offset;  /* file offset; 0 => resolve symbol */
	u32         pid;     /* 0 => every process mapping this inode */
	bool        uretprobe;
};

struct aegean_user_uprobe_ops {
	/* Process context. Do not sleep. regs follow x86-64 pt_regs. */
	void (*on_entry)(struct pt_regs *regs, void *priv);
	void (*on_ret)(struct pt_regs *regs, unsigned long retval, void *priv);
};

/*
 * Go ABIInternal integer slots on amd64 (Go 1.17+):
 *   0:AX 1:BX 2:CX 3:DI 4:SI 5:R8 6:R9 7:R10 8:R11
 * Current goroutine pointer is R14. Methods place the receiver in slot 0.
 * A Go string occupies two slots (ptr, len); a slice occupies three.
 */
static inline u64 aegean_go_slot(const struct pt_regs *regs, unsigned int idx)
{
	switch (idx) {
	case 0: return regs->ax;
	case 1: return regs->bx;
	case 2: return regs->cx;
	case 3: return regs->di;
	case 4: return regs->si;
	case 5: return regs->r8;
	case 6: return regs->r9;
	case 7: return regs->r10;
	case 8: return regs->r11;
	default: return 0;
	}
}

static inline u64 aegean_go_g(const struct pt_regs *regs)
{
	return regs->r14;
}

#endif /* __KERNEL__ */

#endif /* _AEGEAN_HOOK_USER_H_ */
