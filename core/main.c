// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "aegean_rt: " fmt

#include <linux/debugfs.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/seq_file.h>

#include "internal.h"

static struct dentry *rt_dbg_dir;

static int rt_status_show(struct seq_file *m, void *v)
{
	seq_printf(m, "=== Aegean Minimal Runtime (ABI v%u) ===\n\n",
		   AEGEAN_RT_ABI_VERSION);
	aegean_lifecycle_dump(m);
	seq_puts(m, "\n");
	aegean_async_dump(m);
	seq_puts(m, "\n");
	aegean_mem_dump(m);
	seq_puts(m, "\n");
	aegean_slab_dump(m);
	seq_puts(m, "\n");
	aegean_rb_dump(m);
	seq_puts(m, "\n");
	aegean_obj_storage_dump(m);
	seq_puts(m, "\n");
	aegean_ctl_dump(m);
	return 0;
}

DEFINE_SHOW_ATTRIBUTE(rt_status);

static int __init aegean_rt_init(void)
{
	int err;

	err = aegean_mem_init();
	if (err)
		return err;
	err = aegean_slab_init();
	if (err)
		goto err_mem;
	err = aegean_rb_init();
	if (err)
		goto err_slab;
	err = aegean_obj_storage_init();
	if (err)
		goto err_rb;
	err = aegean_async_init();
	if (err)
		goto err_obj;
	err = aegean_lifecycle_init();
	if (err)
		goto err_async;
	err = aegean_ctl_init();
	if (err)
		goto err_lifecycle;

	rt_dbg_dir = debugfs_create_dir("aegean_rt", NULL);
	if (!IS_ERR_OR_NULL(rt_dbg_dir))
		debugfs_create_file("status", 0444, rt_dbg_dir, NULL,
				    &rt_status_fops);

	pr_info("loaded minimal runtime (ABI v%u)\n", AEGEAN_RT_ABI_VERSION);
	return 0;

err_lifecycle:
	aegean_lifecycle_exit();
err_async:
	aegean_async_exit();
err_obj:
	aegean_obj_storage_exit();
err_rb:
	aegean_rb_exit();
err_slab:
	aegean_slab_exit();
err_mem:
	aegean_mem_exit();
	return err;
}

static void __exit aegean_rt_exit(void)
{
	debugfs_remove_recursive(rt_dbg_dir);
	rt_dbg_dir = NULL;

	aegean_ctl_exit();
	aegean_lifecycle_exit();
	aegean_async_exit();
	aegean_obj_storage_exit();
	aegean_rb_exit();
	aegean_slab_exit();
	aegean_mem_exit();

	pr_info("unloaded minimal runtime\n");
}

module_init(aegean_rt_init);
module_exit(aegean_rt_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Aegean Project");
MODULE_DESCRIPTION("Minimal Aegean Kernel Offloading Runtime");
