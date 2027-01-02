// SPDX-License-Identifier: GPL-2.0
/*
 * aegean_hook_user.ko — official kernel fallback for the `user` domain.
 *
 * Registers AEGEAN_HOOK_USER_UPROBE and installs inode-based uprobes via
 * the exported uprobe_register() API. Userspace trampolines remain the
 * fast path; this backend covers targets that cannot be patched in-process.
 */
#define pr_fmt(fmt) "aegean_hook_user: " fmt

#include <linux/elf.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uprobes.h>

#include "aegean_rt.h"
#include "hooks/user.h"

struct user_uprobe_priv {
	struct aegean_point     *pt;
	struct inode            *inode;
	struct uprobe           *uprobe;
	struct uprobe_consumer   uc;
	loff_t                   offset;
	u32                      pid;
	bool                     uretprobe;
	char                     path[256];
	char                     symbol[128];
};

static int elf_symbol_offset(struct file *file, const char *symbol, loff_t *out)
{
	Elf64_Ehdr eh;
	Elf64_Phdr *phdrs = NULL;
	Elf64_Shdr *shdrs = NULL;
	loff_t pos;
	u16 i;
	int ret = -ENOENT;

	pos = 0;
	if (kernel_read(file, &eh, sizeof(eh), &pos) != sizeof(eh))
		return -EIO;
	if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
	    eh.e_ident[EI_CLASS] != ELFCLASS64 ||
	    eh.e_phoff == 0 || eh.e_shoff == 0)
		return -EINVAL;

	phdrs = kvmalloc_array(eh.e_phnum, sizeof(*phdrs), GFP_KERNEL);
	shdrs = kvmalloc_array(eh.e_shnum, sizeof(*shdrs), GFP_KERNEL);
	if (!phdrs || !shdrs) {
		ret = -ENOMEM;
		goto out;
	}

	pos = eh.e_phoff;
	if (kernel_read(file, phdrs, eh.e_phnum * sizeof(*phdrs), &pos) !=
	    eh.e_phnum * sizeof(*phdrs)) {
		ret = -EIO;
		goto out;
	}
	pos = eh.e_shoff;
	if (kernel_read(file, shdrs, eh.e_shnum * sizeof(*shdrs), &pos) !=
	    eh.e_shnum * sizeof(*shdrs)) {
		ret = -EIO;
		goto out;
	}

	for (i = 0; i < eh.e_shnum; i++) {
		Elf64_Sym *syms;
		char *strtab;
		u32 nsyms, j;

		if (shdrs[i].sh_type != SHT_SYMTAB &&
		    shdrs[i].sh_type != SHT_DYNSYM)
			continue;
		if (shdrs[i].sh_link >= eh.e_shnum)
			continue;

		syms = kvmalloc(shdrs[i].sh_size, GFP_KERNEL);
		strtab = kvmalloc(shdrs[shdrs[i].sh_link].sh_size, GFP_KERNEL);
		if (!syms || !strtab) {
			kvfree(syms);
			kvfree(strtab);
			ret = -ENOMEM;
			goto out;
		}

		pos = shdrs[i].sh_offset;
		if (kernel_read(file, syms, shdrs[i].sh_size, &pos) !=
		    shdrs[i].sh_size) {
			kvfree(syms);
			kvfree(strtab);
			ret = -EIO;
			goto out;
		}
		pos = shdrs[shdrs[i].sh_link].sh_offset;
		if (kernel_read(file, strtab, shdrs[shdrs[i].sh_link].sh_size,
				&pos) != shdrs[shdrs[i].sh_link].sh_size) {
			kvfree(syms);
			kvfree(strtab);
			ret = -EIO;
			goto out;
		}

		nsyms = shdrs[i].sh_size / sizeof(Elf64_Sym);
		for (j = 0; j < nsyms; j++) {
			u16 p;
			u32 name = syms[j].st_name;

			if (ELF64_ST_TYPE(syms[j].st_info) != STT_FUNC ||
			    syms[j].st_value == 0)
				continue;
			if (name >= shdrs[shdrs[i].sh_link].sh_size)
				continue;
			if (strcmp(strtab + name, symbol) != 0)
				continue;

			for (p = 0; p < eh.e_phnum; p++) {
				u64 vaddr = syms[j].st_value;

				if (phdrs[p].p_type != PT_LOAD)
					continue;
				if (vaddr < phdrs[p].p_vaddr ||
				    vaddr >= phdrs[p].p_vaddr + phdrs[p].p_filesz)
					continue;
				*out = (loff_t)(phdrs[p].p_offset +
						(vaddr - phdrs[p].p_vaddr));
				ret = 0;
				kvfree(syms);
				kvfree(strtab);
				goto out;
			}
		}
		kvfree(syms);
		kvfree(strtab);
	}

out:
	kvfree(phdrs);
	kvfree(shdrs);
	return ret;
}

static bool user_uprobe_filter(struct uprobe_consumer *self, struct mm_struct *mm)
{
	struct user_uprobe_priv *bp = container_of(self, struct user_uprobe_priv, uc);

	(void)mm;
	if (!bp->pid)
		return true;
	return task_tgid_nr(current) == bp->pid;
}

static int user_uprobe_handler(struct uprobe_consumer *self, struct pt_regs *regs,
			       u64 *data)
{
	struct user_uprobe_priv *bp = container_of(self, struct user_uprobe_priv, uc);
	struct aegean_cb *cb;

	(void)data;
	rcu_read_lock();
	cb = aegean_enter(bp->pt);
	if (cb) {
		const struct aegean_user_uprobe_ops *ops = aegean_cb_ops(cb);

		if (ops && ops->on_entry)
			ops->on_entry(regs, aegean_cb_priv(cb));
		aegean_exit(cb);
	}
	rcu_read_unlock();
	return 0;
}

static int user_uretprobe_handler(struct uprobe_consumer *self, unsigned long func,
				  struct pt_regs *regs, u64 *data)
{
	struct user_uprobe_priv *bp = container_of(self, struct user_uprobe_priv, uc);
	struct aegean_cb *cb;

	(void)func;
	(void)data;
	rcu_read_lock();
	cb = aegean_enter(bp->pt);
	if (cb) {
		const struct aegean_user_uprobe_ops *ops = aegean_cb_ops(cb);

		if (ops && ops->on_ret)
			ops->on_ret(regs, regs_return_value(regs),
				    aegean_cb_priv(cb));
		aegean_exit(cb);
	}
	rcu_read_unlock();
	return 0;
}

static int user_attach(struct aegean_point *pt, const struct aegean_desc *desc)
{
	const struct aegean_user_uprobe_target *tgt = desc->target;
	struct user_uprobe_priv *bp;
	struct file *file;
	struct path path;
	loff_t offset;
	int err;

	if (!tgt || !tgt->path || !tgt->path[0])
		return -EINVAL;
	if (tgt->offset == 0 && (!tgt->symbol || !tgt->symbol[0]))
		return -EINVAL;

	bp = kzalloc(sizeof(*bp), GFP_KERNEL);
	if (!bp)
		return -ENOMEM;

	strscpy(bp->path, tgt->path, sizeof(bp->path));
	if (tgt->symbol)
		strscpy(bp->symbol, tgt->symbol, sizeof(bp->symbol));
	bp->pid = tgt->pid;
	bp->uretprobe = tgt->uretprobe || (desc->ops &&
		((const struct aegean_user_uprobe_ops *)desc->ops)->on_ret);
	bp->pt = pt;

	err = kern_path(bp->path, LOOKUP_FOLLOW, &path);
	if (err) {
		pr_err("kern_path %s failed: %d\n", bp->path, err);
		goto err_free;
	}
	bp->inode = igrab(d_inode(path.dentry));
	path_put(&path);
	if (!bp->inode) {
		err = -ENOENT;
		goto err_free;
	}

	offset = tgt->offset;
	if (offset == 0) {
		file = filp_open(bp->path, O_RDONLY, 0);
		if (IS_ERR(file)) {
			err = PTR_ERR(file);
			pr_err("filp_open %s failed: %d\n", bp->path, err);
			goto err_inode;
		}
		err = elf_symbol_offset(file, bp->symbol, &offset);
		filp_close(file, NULL);
		if (err) {
			pr_err("symbol %s in %s failed: %d\n", bp->symbol, bp->path, err);
			goto err_inode;
		}
	}
	bp->offset = offset;

	bp->uc.handler = user_uprobe_handler;
	bp->uc.ret_handler = bp->uretprobe ? user_uretprobe_handler : NULL;
	bp->uc.filter = user_uprobe_filter;

	bp->uprobe = uprobe_register(bp->inode, bp->offset, 0, &bp->uc);
	if (IS_ERR(bp->uprobe)) {
		err = PTR_ERR(bp->uprobe);
		bp->uprobe = NULL;
		pr_err("uprobe_register %s off=%lld failed: %d\n",
		       bp->path, (long long)bp->offset, err);
		goto err_inode;
	}

	aegean_point_set_priv(pt, bp);
	pr_info("attached '%s' path=%s offset=%lld pid=%u uret=%d\n",
		aegean_point_name(pt), bp->path, (long long)bp->offset,
		bp->pid, bp->uretprobe);
	return 0;

err_inode:
	iput(bp->inode);
err_free:
	kfree(bp);
	return err;
}

static void user_detach(struct aegean_point *pt)
{
	struct user_uprobe_priv *bp = aegean_point_get_priv(pt);

	if (!bp)
		return;
	aegean_point_set_priv(pt, NULL);
	if (bp->uprobe) {
		uprobe_unregister_nosync(bp->uprobe, &bp->uc);
		uprobe_unregister_sync();
	}
	synchronize_rcu();
	if (bp->inode)
		iput(bp->inode);
	kfree(bp);
}

static bool user_matches(const struct aegean_point *pt,
			 const struct aegean_desc *desc)
{
	const struct user_uprobe_priv *bp = aegean_point_get_priv(pt);
	const struct aegean_user_uprobe_target *tgt = desc->target;

	if (!bp || !tgt || !tgt->path)
		return false;
	if (strcmp(bp->path, tgt->path) != 0)
		return false;
	if (tgt->offset)
		return bp->offset == tgt->offset;
	if (tgt->symbol && bp->symbol[0])
		return strcmp(bp->symbol, tgt->symbol) == 0;
	return false;
}

static const struct aegean_backend user_backend = {
	.owner   = THIS_MODULE,
	.type    = AEGEAN_HOOK_USER_UPROBE,
	.name    = "user",
	.attach  = user_attach,
	.detach  = user_detach,
	.matches = user_matches,
};

static int __init user_hook_init(void)
{
	return aegean_backend_register(&user_backend);
}

static void __exit user_hook_exit(void)
{
	aegean_backend_unregister(AEGEAN_HOOK_USER_UPROBE);
}

module_init(user_hook_init);
module_exit(user_hook_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Aegean Project");
MODULE_DESCRIPTION("Aegean official user-domain hook backend");
