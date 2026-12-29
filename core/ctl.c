// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "aegean_rt: " fmt

#include <linux/anon_inodes.h>
#include <linux/atomic.h>
#include <linux/err.h>
#include <linux/export.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/miscdevice.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/smp.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/stdarg.h>

#include "internal.h"

#define AEGEAN_RT_LOG_RB_SIZE	(64U * 1024U)

static struct aegean_ringbuf *log_rb;
static atomic_t stat_fd_links = ATOMIC_INIT(0);

/* ==================== Structured Kernel Log Stream ==================== */

void aegean_rt_log(const char *tag, const char *fmt, ...)
{
	struct aegean_rt_log_rec rec;
	va_list args;

	if (!log_rb || !fmt)
		return;

	memset(&rec, 0, sizeof(rec));
	rec.ts_ns = ktime_get_boottime_ns();
	rec.cpu = raw_smp_processor_id();
	rec.pid = current ? task_pid_nr(current) : 0;
	strscpy(rec.tag, tag ? tag : "rt", sizeof(rec.tag));

	va_start(args, fmt);
	vsnprintf(rec.msg, sizeof(rec.msg), fmt, args);
	va_end(args);

	aegean_rb_submit(log_rb, &rec, sizeof(rec), AEGEAN_RB_F_AUTO_WAKEUP);
}
EXPORT_SYMBOL_GPL(aegean_rt_log);

/* ==================== FD-Bound Auto-Detach Link ==================== */

struct aegean_fd_link {
	char name[AEGEAN_RT_NAME_MAX];
};

static int fd_link_release(struct inode *inode, struct file *file)
{
	struct aegean_fd_link *link = file->private_data;

	if (link) {
		aegean_point_detach_by_name(link->name, true);
		kfree(link);
	}
	atomic_dec(&stat_fd_links);
	return 0;
}

static const struct file_operations fd_link_fops = {
	.owner   = THIS_MODULE,
	.release = fd_link_release,
};

static long ctl_bind_link(void __user *argp)
{
	struct aegean_rt_bind_link req;
	struct aegean_fd_link *link;
	int fd, err;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	req.name[AEGEAN_RT_NAME_MAX - 1] = '\0';
	if (!req.name[0])
		return -EINVAL;

	err = aegean_point_verify(req.name);
	if (err)
		return err;

	link = kzalloc(sizeof(*link), GFP_KERNEL);
	if (!link)
		return -ENOMEM;
	strscpy(link->name, req.name, sizeof(link->name));

	atomic_inc(&stat_fd_links);
	fd = anon_inode_getfd("[aegean-rt-link]", &fd_link_fops, link,
			      O_CLOEXEC);
	if (fd < 0) {
		atomic_dec(&stat_fd_links);
		kfree(link);
		return fd;
	}

	req.fd = fd;
	if (copy_to_user(argp, &req, sizeof(req)))
		return -EFAULT;

	aegean_rt_log("fd_link", "bound '%s'", req.name);
	return 0;
}

/* ==================== Control Device (/dev/aegean_rt) ==================== */

static long ctl_get_stats(void __user *argp)
{
	struct aegean_rt_stats *st;
	long ret = 0;

	st = kzalloc(sizeof(*st), GFP_KERNEL);
	if (!st)
		return -ENOMEM;

	aegean_lifecycle_fill_stats(st);
	st->mem_count = aegean_mem_count();
	st->obj_storage_count = aegean_obj_storage_count();
	st->slab_count = aegean_slab_count();
	st->ringbuf_count = aegean_rb_count();
	aegean_async_counts(&st->active_timers, &st->active_works);
	st->active_fd_links = (u32)atomic_read(&stat_fd_links);

	if (copy_to_user(argp, st, sizeof(*st)))
		ret = -EFAULT;

	kfree(st);
	return ret;
}

static long ctl_open_mem(void __user *argp)
{
	struct aegean_rt_open_mem req;
	int err;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	req.name[AEGEAN_RT_NAME_MAX - 1] = '\0';

	err = aegean_mem_open_fd(req.name, &req);
	if (err)
		return err;

	if (copy_to_user(argp, &req, sizeof(req)))
		return -EFAULT;
	return 0;
}

static long ctl_open_rb(void __user *argp)
{
	struct aegean_rt_open_rb req;
	int err;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	req.name[AEGEAN_RT_NAME_MAX - 1] = '\0';

	err = aegean_rb_open_fd(req.name, &req);
	if (err)
		return err;

	if (copy_to_user(argp, &req, sizeof(req)))
		return -EFAULT;
	return 0;
}

static long ctl_detach_one(void __user *argp)
{
	struct aegean_rt_detach_req req;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	req.name[AEGEAN_RT_NAME_MAX - 1] = '\0';
	if (!req.name[0])
		return -EINVAL;

	return aegean_point_detach_by_name(req.name, false);
}

static long ctl_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *argp = (void __user *)arg;

	switch (cmd) {
	case AEGEAN_RT_CTL_GET_STATS:
		return ctl_get_stats(argp);
	case AEGEAN_RT_CTL_BIND_LINK:
		return ctl_bind_link(argp);
	case AEGEAN_RT_CTL_OPEN_MEM:
		return ctl_open_mem(argp);
	case AEGEAN_RT_CTL_OPEN_RINGBUF:
		return ctl_open_rb(argp);
	case AEGEAN_RT_CTL_DETACH_ONE:
		return ctl_detach_one(argp);
	case AEGEAN_RT_CTL_DETACH_ALL:
		aegean_point_detach_all();
		return 0;
	default:
		return -ENOTTY;
	}
}

static const struct file_operations ctl_fops = {
	.owner          = THIS_MODULE,
	.unlocked_ioctl = ctl_ioctl,
	.compat_ioctl   = ctl_ioctl,
};

static struct miscdevice ctl_miscdev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = "aegean_rt",
	.fops  = &ctl_fops,
	.mode  = 0600,
};

u32 aegean_ctl_link_count(void)
{
	return (u32)atomic_read(&stat_fd_links);
}

void aegean_ctl_dump(struct seq_file *m)
{
	seq_printf(m, "[Control Plane (/dev/aegean_rt)]\n  active_fd_links=%d\n",
		   atomic_read(&stat_fd_links));
}

int aegean_ctl_init(void)
{
	int err;

	log_rb = aegean_rb_create(AEGEAN_RT_LOG_RB_NAME, AEGEAN_RT_LOG_RB_SIZE,
				  AEGEAN_RT_RB_K2U);
	if (IS_ERR(log_rb)) {
		err = PTR_ERR(log_rb);
		log_rb = NULL;
		return err;
	}

	err = misc_register(&ctl_miscdev);
	if (err) {
		aegean_rb_destroy(log_rb);
		log_rb = NULL;
		return err;
	}

	aegean_rt_log("rt", "minimal runtime initialized (abi=%u)",
		      AEGEAN_RT_ABI_VERSION);
	return 0;
}

void aegean_ctl_exit(void)
{
	misc_deregister(&ctl_miscdev);
	if (log_rb) {
		struct aegean_ringbuf *rb = log_rb;

		log_rb = NULL;
		aegean_rb_destroy(rb);
	}
}
