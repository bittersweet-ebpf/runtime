// SPDX-License-Identifier: GPL-2.0
/*
 * libaegean_hook_user.so — official userspace `user` domain backend.
 *
 * LD_PRELOAD runtime that:
 *   - loads a policy .so exporting aegean_user_policy
 *   - resolves symbols in the main executable
 *   - patches function entries with a 5-byte jmp to a nearby trampoline
 *   - restores original bytes on unload
 *
 * Fast path saves only the SysV argument registers and calls native C
 * callbacks through writable pointer slots (hot-swappable, no VM, no pt_regs).
 */
#define _GNU_SOURCE

#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "hooks/user.h"

#define AEGEAN_RT_DEV_PATH	"/dev/aegean_rt"
#define AEGEAN_RT_NAME_MAX	64U
#define AEGEAN_RT_IOCTL_MAGIC	'A'

struct aegean_rt_open_mem {
	char     name[AEGEAN_RT_NAME_MAX];
	uint64_t size;
	uint32_t layout_ver;
	int32_t  fd;
};

#define AEGEAN_RT_CTL_OPEN_MEM \
	_IOWR(AEGEAN_RT_IOCTL_MAGIC, 3, struct aegean_rt_open_mem)

#define TRAMP_SLAB_SIZE		(64U * 1024U)
#define MAX_HOOKS		64
#define MAX_STOLEN		16

struct hook_slot {
	uintptr_t addr;
	int       stolen;
	int       patch_off;
	uint8_t   orig[MAX_STOLEN];
	void    **slots;
	bool      live;
};

static struct hook_slot g_hooks[MAX_HOOKS];
static int g_nr_hooks;
static uint8_t *g_tramp_slab;
static size_t g_tramp_used;
static void *g_policy_handle;
static const struct aegean_user_policy *g_policy;
static void *g_shm;
static size_t g_shm_size;
static int g_shm_fd = -1;
static int g_ctl_fd = -1;

static int decode_modrm(const uint8_t *p, int *rip_rel)
{
	uint8_t modrm = p[0];
	uint8_t mod = (modrm >> 6) & 3;
	uint8_t rm = modrm & 7;
	int len = 1;

	*rip_rel = 0;
	if (mod == 3)
		return len;

	if (rm == 4) {
		uint8_t sib = p[1];
		uint8_t base = sib & 7;

		len += 1;
		if (mod == 0 && base == 5)
			len += 4;
	} else if (mod == 0 && rm == 5) {
		*rip_rel = 1;
		len += 4;
	}

	if (mod == 1)
		len += 1;
	else if (mod == 2)
		len += 4;
	return len;
}

static int x86_insn_len(const uint8_t *code, int *rip_rel)
{
	int pos = 0;
	uint8_t rex = 0;
	uint8_t op;

	*rip_rel = 0;

	if (code[0] == 0xf3 && code[1] == 0x0f && code[2] == 0x1e &&
	    code[3] == 0xfa)
		return 4;

	while (code[pos] == 0x66 || code[pos] == 0xf2 || code[pos] == 0xf3 ||
	       code[pos] == 0xf0 || code[pos] == 0x2e || code[pos] == 0x3e ||
	       code[pos] == 0x26 || code[pos] == 0x64 || code[pos] == 0x65 ||
	       code[pos] == 0x67)
		pos++;
	if ((code[pos] & 0xf0) == 0x40)
		rex = code[pos++];

	op = code[pos++];

	if ((op >= 0x50 && op <= 0x5f) || (op >= 0x90 && op <= 0x99) ||
	    op == 0x9c || op == 0x9d || op == 0x9e || op == 0x9f ||
	    op == 0xc3 || op == 0xc9 || op == 0xcc || op == 0xcb)
		return pos;

	if (op == 0x04 || op == 0x0c || op == 0x14 || op == 0x1c ||
	    op == 0x24 || op == 0x2c || op == 0x34 || op == 0x3c ||
	    op == 0x6a || op == 0xa8 || op == 0xcd || op == 0xeb ||
	    (op >= 0x70 && op <= 0x7f) || (op >= 0xb0 && op <= 0xb7))
		return pos + 1;

	if (op == 0x05 || op == 0x0d || op == 0x15 || op == 0x1d ||
	    op == 0x25 || op == 0x2d || op == 0x35 || op == 0x3d ||
	    op == 0x68 || op == 0xa9)
		return pos + 4;

	if (op >= 0xb8 && op <= 0xbf)
		return pos + ((rex & 0x08) ? 8 : 4);

	if (op == 0xe8 || op == 0xe9) {
		*rip_rel = 1;
		return pos + 4;
	}

	if ((op <= 0x3f && (op & 7) <= 3) || op == 0x63 || op == 0x84 ||
	    op == 0x85 || op == 0x86 || op == 0x87 ||
	    (op >= 0x88 && op <= 0x8e) || op == 0x8d ||
	    (op >= 0xd0 && op <= 0xd3) || op == 0xfe || op == 0xff) {
		int n = decode_modrm(code + pos, rip_rel);

		return n < 0 ? -1 : pos + n;
	}

	if (op == 0x80 || op == 0x82 || op == 0x83 || op == 0xc0 ||
	    op == 0xc1 || op == 0xc6 || op == 0x6b) {
		int rel = 0;
		int n = decode_modrm(code + pos, &rel);

		*rip_rel |= rel;
		return pos + n + 1;
	}

	if (op == 0x81 || op == 0xc7 || op == 0x69) {
		int rel = 0;
		int n = decode_modrm(code + pos, &rel);

		*rip_rel |= rel;
		return pos + n + 4;
	}

	if (op == 0xf6 || op == 0xf7) {
		int rel = 0;
		int n = decode_modrm(code + pos, &rel);
		uint8_t reg = (code[pos] >> 3) & 7;

		*rip_rel |= rel;
		if (reg == 0)
			return pos + n + ((op == 0xf6) ? 1 : 4);
		return pos + n;
	}

	if (op == 0x0f) {
		uint8_t op2 = code[pos++];

		if (op2 >= 0x80 && op2 <= 0x8f) {
			*rip_rel = 1;
			return pos + 4;
		}
		if (op2 == 0x1f || op2 == 0xb6 || op2 == 0xb7 ||
		    op2 == 0xbe || op2 == 0xbf || op2 == 0xaf ||
		    (op2 >= 0x40 && op2 <= 0x4f) ||
		    (op2 >= 0x90 && op2 <= 0x9f)) {
			int n = decode_modrm(code + pos, rip_rel);

			return pos + n;
		}
	}

	return -1;
}

static uint8_t *alloc_nearby_slab(uintptr_t near_addr)
{
	static const int64_t offsets[] = {
		0x00100000LL, 0x00400000LL, 0x01000000LL, 0x04000000LL,
		0x10000000LL, 0x20000000LL, -0x00400000LL, -0x01000000LL,
	};
	size_t i;

	for (i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
		int64_t cand = (int64_t)near_addr + offsets[i];
		void *hint, *p;
		int64_t diff;

		if (cand < 0x100000LL)
			continue;
		hint = (void *)((uintptr_t)cand & ~4095UL);
		p = mmap(hint, TRAMP_SLAB_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (p == MAP_FAILED)
			continue;
		diff = (int64_t)(uintptr_t)p - (int64_t)near_addr;
		if (diff > -0x70000000LL && diff < 0x70000000LL)
			return (uint8_t *)p;
		munmap(p, TRAMP_SLAB_SIZE);
	}
	return NULL;
}

static inline void emit_bytes(uint8_t **p, const void *src, size_t n)
{
	memcpy(*p, src, n);
	*p += n;
}

static void emit_load_slot_and_call(uint8_t **p, void **slot)
{
	uint8_t *mov;
	int32_t disp;

	/* mov rax, [rip+disp32] ; test rax,rax ; jz +2 ; call rax */
	mov = *p;
	(*p)[0] = 0x48;
	(*p)[1] = 0x8b;
	(*p)[2] = 0x05;
	*p += 7;
	disp = (int32_t)((uint8_t *)slot - *p);
	memcpy(mov + 3, &disp, 4);

	(*p)[0] = 0x48;
	(*p)[1] = 0x85;
	(*p)[2] = 0xc0; /* test %rax, %rax */
	(*p)[3] = 0x74;
	(*p)[4] = 0x02; /* jz +2 */
	(*p)[5] = 0xff;
	(*p)[6] = 0xd0; /* call *%rax */
	*p += 7;
}

static void emit_save_args(uint8_t **p)
{
	static const uint8_t pro[] = {
		0x57, 0x56, 0x52, 0x51,
		0x41, 0x50, 0x41, 0x51,
		0x48, 0x83, 0xec, 0x08,
	};

	emit_bytes(p, pro, sizeof(pro));
}

static void emit_restore_args(uint8_t **p)
{
	static const uint8_t epi[] = {
		0x48, 0x83, 0xc4, 0x08,
		0x41, 0x59, 0x41, 0x58,
		0x59, 0x5a, 0x5e, 0x5f,
	};

	emit_bytes(p, epi, sizeof(epi));
}

static int patch_text(uintptr_t addr, int patch_off, int stolen,
		      const uint8_t *tramp)
{
	uint8_t *target = (uint8_t *)addr;
	uintptr_t patch = addr + (uintptr_t)patch_off;
	uintptr_t page_start = patch & ~4095UL;
	size_t page_len = ((patch + 5 - page_start) + 4095UL) & ~4095UL;
	int64_t disp64 = (int64_t)(uintptr_t)tramp - (int64_t)(patch + 5);
	int32_t disp32;
	int i;

	if (disp64 < INT32_MIN || disp64 > INT32_MAX)
		return -1;
	if (mprotect((void *)page_start, page_len,
		     PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
		return -1;

	target[patch_off] = 0xe9;
	disp32 = (int32_t)disp64;
	memcpy(target + patch_off + 1, &disp32, 4);
	for (i = patch_off + 5; i < stolen; i++)
		target[i] = 0x90;

	__builtin___clear_cache((char *)target, (char *)target + stolen);
	mprotect((void *)page_start, page_len, PROT_READ | PROT_EXEC);
	return 0;
}

static int restore_text(struct hook_slot *h)
{
	uint8_t *target = (uint8_t *)h->addr;
	uintptr_t page_start = h->addr & ~4095UL;
	size_t page_len = ((h->addr + (uintptr_t)h->stolen - page_start) + 4095UL) &
			  ~4095UL;

	if (mprotect((void *)page_start, page_len,
		     PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
		return -1;
	memcpy(target, h->orig, (size_t)h->stolen);
	__builtin___clear_cache((char *)target, (char *)target + h->stolen);
	mprotect((void *)page_start, page_len, PROT_READ | PROT_EXEC);
	return 0;
}

static int install_hook(uintptr_t target_addr, void *entry_cb, void *exit_cb)
{
	uint8_t *target = (uint8_t *)target_addr;
	struct hook_slot *h;
	int stolen = 0;
	int patch_off = 0;
	uint8_t *tramp, *p;
	void **slots;

	if (g_nr_hooks >= MAX_HOOKS)
		return -1;

	if (target[0] == 0xf3 && target[1] == 0x0f && target[2] == 0x1e &&
	    target[3] == 0xfa)
		patch_off = 4;

	stolen = patch_off;
	while (stolen < patch_off + 5) {
		int rip_rel = 0;
		int ilen = x86_insn_len(target + stolen, &rip_rel);

		if (ilen <= 0 || rip_rel || stolen + ilen > MAX_STOLEN)
			return -1;
		stolen += ilen;
	}

	if (!g_tramp_slab) {
		g_tramp_slab = alloc_nearby_slab(target_addr);
		if (!g_tramp_slab)
			return -1;
	}
	if (g_tramp_used + 192 > TRAMP_SLAB_SIZE)
		return -1;

	g_tramp_used = (g_tramp_used + 15U) & ~15U;
	tramp = g_tramp_slab + g_tramp_used;
	p = tramp;
	slots = (void **)(g_tramp_slab + ((g_tramp_used + 160U + 15U) & ~15U));
	if ((uint8_t *)(slots + 2) > g_tramp_slab + TRAMP_SLAB_SIZE)
		return -1;

	h = &g_hooks[g_nr_hooks];
	memset(h, 0, sizeof(*h));
	h->addr = target_addr;
	h->stolen = stolen;
	h->patch_off = patch_off;
	memcpy(h->orig, target, (size_t)stolen);
	h->slots = slots;
	slots[0] = entry_cb;
	slots[1] = exit_cb;

	if (entry_cb) {
		emit_save_args(&p);
		emit_load_slot_and_call(&p, &slots[0]);
		emit_restore_args(&p);
	}

	if (exit_cb) {
		uint8_t *call_disp, *after_call, *orig_stub;
		int32_t cdisp, back;
		uint8_t jmp_op = 0xe9;

		p[0] = 0x48;
		p[1] = 0x83;
		p[2] = 0xec;
		p[3] = 0x08;
		p[4] = 0xe8;
		p += 5;
		call_disp = p;
		p += 4;
		after_call = p;

		p[0] = 0x50;                         /* push %rax */
		p[1] = 0x48; p[2] = 0x83; p[3] = 0xec; p[4] = 0x08;
		p[5] = 0x48; p[6] = 0x89; p[7] = 0xc7; /* mov %rax, %rdi */
		p += 8;
		emit_load_slot_and_call(&p, &slots[1]);
		p[0] = 0x48; p[1] = 0x83; p[2] = 0xc4; p[3] = 0x08;
		p[4] = 0x58;                         /* pop %rax */
		p[5] = 0x48; p[6] = 0x83; p[7] = 0xc4; p[8] = 0x08;
		p[9] = 0xc3;
		p += 10;

		orig_stub = p;
		cdisp = (int32_t)((intptr_t)orig_stub - (intptr_t)after_call);
		memcpy(call_disp, &cdisp, 4);
		emit_bytes(&p, target + patch_off, (size_t)(stolen - patch_off));
		emit_bytes(&p, &jmp_op, 1);
		back = (int32_t)((intptr_t)(target + stolen) - (intptr_t)(p + 4));
		emit_bytes(&p, &back, 4);
	} else {
		uint8_t jmp_op = 0xe9;
		int32_t back;

		emit_bytes(&p, target + patch_off, (size_t)(stolen - patch_off));
		emit_bytes(&p, &jmp_op, 1);
		back = (int32_t)((intptr_t)(target + stolen) - (intptr_t)(p + 4));
		emit_bytes(&p, &back, 4);
	}

	g_tramp_used = (size_t)(((uint8_t *)(slots + 2) - g_tramp_slab + 15U) & ~15U);

	if (patch_text(target_addr, patch_off, stolen, tramp) != 0)
		return -1;
	h->live = true;
	g_nr_hooks++;
	return 0;
}

static int phdr_base_cb(struct dl_phdr_info *info, size_t size, void *data)
{
	(void)size;
	if (!info->dlpi_name || info->dlpi_name[0] == '\0') {
		*(uintptr_t *)data = (uintptr_t)info->dlpi_addr;
		return 1;
	}
	return 0;
}

static uintptr_t lookup_symbol(const char *sym_name)
{
	int fd = open("/proc/self/exe", O_RDONLY);
	struct stat st;
	uint8_t *elf;
	const Elf64_Ehdr *eh;
	const Elf64_Shdr *shdrs;
	uintptr_t load_bias = 0;
	uintptr_t found = 0;
	uint16_t i;

	if (fd < 0)
		return 0;
	if (fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(Elf64_Ehdr)) {
		close(fd);
		return 0;
	}

	elf = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	close(fd);
	if (elf == MAP_FAILED)
		return 0;

	eh = (const Elf64_Ehdr *)elf;
	if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 ||
	    eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_shoff == 0) {
		munmap(elf, (size_t)st.st_size);
		return 0;
	}

	if (eh->e_type == ET_DYN)
		dl_iterate_phdr(phdr_base_cb, &load_bias);

	shdrs = (const Elf64_Shdr *)(elf + eh->e_shoff);
	for (i = 0; i < eh->e_shnum && !found; i++) {
		const Elf64_Sym *syms;
		const char *strtab;
		size_t nsyms, j;

		if (shdrs[i].sh_type != SHT_SYMTAB &&
		    shdrs[i].sh_type != SHT_DYNSYM)
			continue;
		syms = (const Elf64_Sym *)(elf + shdrs[i].sh_offset);
		nsyms = shdrs[i].sh_size / sizeof(Elf64_Sym);
		strtab = (const char *)(elf + shdrs[shdrs[i].sh_link].sh_offset);

		for (j = 0; j < nsyms; j++) {
			if (ELF64_ST_TYPE(syms[j].st_info) != STT_FUNC ||
			    syms[j].st_value == 0)
				continue;
			if (strcmp(strtab + syms[j].st_name, sym_name) == 0) {
				found = load_bias + (uintptr_t)syms[j].st_value;
				break;
			}
		}
	}

	munmap(elf, (size_t)st.st_size);
	return found;
}

static int map_optional_shm(const char *shm_name)
{
	const char *fd_env = getenv("AEGEAN_MEM_FD");

	if (fd_env && fd_env[0]) {
		struct stat st;

		g_shm_fd = atoi(fd_env);
		if (fstat(g_shm_fd, &st) != 0)
			return -1;
		g_shm_size = (size_t)st.st_size;
		g_shm = mmap(NULL, g_shm_size, PROT_READ | PROT_WRITE, MAP_SHARED,
			     g_shm_fd, 0);
		return g_shm == MAP_FAILED ? -1 : 0;
	}

	if (!shm_name || !shm_name[0])
		return 0;

	g_ctl_fd = open(AEGEAN_RT_DEV_PATH, O_RDWR | O_CLOEXEC);
	if (g_ctl_fd < 0)
		return 0; /* unprivileged process: policy runs without shm */

	{
		struct aegean_rt_open_mem req;

		memset(&req, 0, sizeof(req));
		snprintf(req.name, sizeof(req.name), "%s", shm_name);
		if (ioctl(g_ctl_fd, AEGEAN_RT_CTL_OPEN_MEM, &req) != 0 ||
		    req.fd < 0)
			return 0;
		g_shm_fd = req.fd;
		g_shm_size = (size_t)req.size;
		g_shm = mmap(NULL, g_shm_size, PROT_READ | PROT_WRITE, MAP_SHARED,
			     g_shm_fd, 0);
		if (g_shm == MAP_FAILED) {
			g_shm = NULL;
			return -1;
		}
	}
	return 0;
}

static int attach_policy(const struct aegean_user_policy *pol)
{
	uint32_t i;
	int attached = 0;

	if (!pol || !pol->probes || pol->nr_probes == 0)
		return -1;

	for (i = 0; i < pol->nr_probes; i++) {
		const struct aegean_user_probe *pr = &pol->probes[i];
		uintptr_t addr;

		if (!pr->symbol || (!pr->on_entry && !pr->on_exit))
			continue;
		addr = lookup_symbol(pr->symbol);
		if (!addr) {
			fprintf(stderr, "aegean_user: symbol '%s' not found\n",
				pr->symbol);
			continue;
		}
		if (install_hook(addr, (void *)pr->on_entry,
				 (void *)pr->on_exit) == 0)
			attached++;
		else
			fprintf(stderr,
				"aegean_user: trampoline failed for '%s'\n",
				pr->symbol);
	}
	return attached;
}

int aegean_user_swap_policy(const struct aegean_user_policy *next)
{
	int i;

	if (!next || !g_policy)
		return -1;

	for (i = 0; i < g_nr_hooks; i++) {
		void *entry = NULL, *exit_cb = NULL;

		if ((uint32_t)i < next->nr_probes) {
			entry = (void *)next->probes[i].on_entry;
			exit_cb = (void *)next->probes[i].on_exit;
		}
		if (!g_hooks[i].slots)
			return -1;
		__atomic_store_n(&g_hooks[i].slots[0], entry, __ATOMIC_RELEASE);
		__atomic_store_n(&g_hooks[i].slots[1], exit_cb, __ATOMIC_RELEASE);
	}

	g_policy = next;
	return 0;
}

static void restore_all(void)
{
	int i;

	for (i = 0; i < g_nr_hooks; i++) {
		if (g_hooks[i].live)
			restore_text(&g_hooks[i]);
		g_hooks[i].live = false;
	}
}

__attribute__((constructor))
static void aegean_user_init(void)
{
	const char *path = getenv("AEGEAN_USER_POLICY");
	int attached;

	if (!path || !path[0])
		return;

	g_policy_handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
	if (!g_policy_handle) {
		fprintf(stderr, "aegean_user: dlopen(%s) failed: %s\n",
			path, dlerror());
		_exit(127);
	}

	g_policy = dlsym(g_policy_handle, "aegean_user_policy");
	if (!g_policy) {
		fprintf(stderr,
			"aegean_user: %s missing aegean_user_policy\n", path);
		_exit(127);
	}

	if (map_optional_shm(g_policy->shm_name) != 0) {
		fprintf(stderr, "aegean_user: failed to map shared memory\n");
		_exit(127);
	}

	if (g_policy->on_init && g_policy->on_init(g_shm, g_shm_size) != 0) {
		fprintf(stderr, "aegean_user: policy on_init failed\n");
		_exit(127);
	}

	attached = attach_policy(g_policy);
	if (attached <= 0) {
		fprintf(stderr, "aegean_user: attached %d probes\n", attached);
		_exit(127);
	}
}

__attribute__((destructor))
static void aegean_user_fini(void)
{
	restore_all();
	if (g_policy && g_policy->on_fini)
		g_policy->on_fini();
	if (g_shm && g_shm != MAP_FAILED)
		munmap(g_shm, g_shm_size);
	if (g_shm_fd >= 0)
		close(g_shm_fd);
	if (g_ctl_fd >= 0)
		close(g_ctl_fd);
	if (g_policy_handle)
		dlclose(g_policy_handle);
	if (g_tramp_slab)
		munmap(g_tramp_slab, TRAMP_SLAB_SIZE);
}
