// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "aegean_rt: " fmt

#include <linux/anon_inodes.h>
#include <linux/err.h>
#include <linux/export.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/refcount.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/vmalloc.h>

#include "../internal.h"

struct mem_region {
	struct list_head list;
	char             name[AEGEAN_RT_NAME_MAX];
	void            *addr;
	size_t           size;
	size_t           alloc_size;
	u32              layout_ver;
	u32              kernel_refcnt;
	refcount_t       buf_refcnt; /* kernel table + active user mmap FDs */
};

static DEFINE_MUTEX(mem_mutex);
static LIST_HEAD(mem_list);

static void mem_region_free(struct mem_region *r)
{
	vfree(r->addr);
	kfree(r);
}

static void mem_buf_put(struct mem_region *r)
{
	if (refcount_dec_and_test(&r->buf_refcnt))
		mem_region_free(r);
}

static int mem_fd_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct mem_region *r = file->private_data;
	unsigned long len = vma->vm_end - vma->vm_start;

	if (vma->vm_pgoff != 0 || len > r->alloc_size)
		return -EINVAL;

	return remap_vmalloc_range(vma, r->addr, 0);
}

static int mem_fd_release(struct inode *inode, struct file *file)
{
	struct mem_region *r = file->private_data;

	if (r)
		mem_buf_put(r);
	return 0;
}

static const struct file_operations mem_fd_fops = {
	.owner   = THIS_MODULE,
	.mmap    = mem_fd_mmap,
	.release = mem_fd_release,
};

static struct mem_region *mem_find_locked(const char *name)
{
	struct mem_region *r;

	list_for_each_entry(r, &mem_list, list) {
		if (!strcmp(r->name, name))
			return r;
	}
	return NULL;
}

void *aegean_mem_acquire(const char *name, size_t size, u32 layout_ver,
			 bool *reused)
{
	struct mem_region *r;
	size_t alloc_size;
	void *addr;

	if (reused)
		*reused = false;
	if (!name || !name[0] || size == 0)
		return NULL;
	if (strnlen(name, AEGEAN_RT_NAME_MAX) >= AEGEAN_RT_NAME_MAX)
		return NULL;

	alloc_size = PAGE_ALIGN(size);
	if (alloc_size < size)
		return NULL;

	mutex_lock(&mem_mutex);
	r = mem_find_locked(name);
	if (r) {
		if (r->size == size && r->layout_ver == layout_ver) {
			r->kernel_refcnt++;
			if (reused)
				*reused = true;
			addr = r->addr;
			mutex_unlock(&mem_mutex);
			return addr;
		}

		/* Refuse destructive resize while another policy still holds it */
		if (r->kernel_refcnt > 0) {
			mutex_unlock(&mem_mutex);
			return NULL;
		}

		/* Safe reallocate when idle */
		list_del(&r->list);
		mem_buf_put(r);
	}

	r = kzalloc(sizeof(*r), GFP_KERNEL);
	if (!r) {
		mutex_unlock(&mem_mutex);
		return NULL;
	}

	addr = vmalloc_user(alloc_size);
	if (!addr) {
		kfree(r);
		mutex_unlock(&mem_mutex);
		return NULL;
	}

	strscpy(r->name, name, sizeof(r->name));
	r->addr = addr;
	r->size = size;
	r->alloc_size = alloc_size;
	r->layout_ver = layout_ver;
	r->kernel_refcnt = 1;
	refcount_set(&r->buf_refcnt, 1);
	list_add_tail(&r->list, &mem_list);
	mutex_unlock(&mem_mutex);

	aegean_rt_log("mem", "allocated '%s' size=%zu ver=%u",
		      name, size, layout_ver);
	return addr;
}
EXPORT_SYMBOL_GPL(aegean_mem_acquire);

void aegean_mem_put(void *addr)
{
	struct mem_region *r;

	if (!addr)
		return;

	mutex_lock(&mem_mutex);
	list_for_each_entry(r, &mem_list, list) {
		if (r->addr == addr) {
			if (r->kernel_refcnt > 0)
				r->kernel_refcnt--;
			break;
		}
	}
	mutex_unlock(&mem_mutex);
}
EXPORT_SYMBOL_GPL(aegean_mem_put);

int aegean_mem_destroy(const char *name)
{
	struct mem_region *r;

	if (!name || !name[0])
		return -EINVAL;

	mutex_lock(&mem_mutex);
	r = mem_find_locked(name);
	if (!r) {
		mutex_unlock(&mem_mutex);
		return -ENOENT;
	}
	if (r->kernel_refcnt > 0) {
		mutex_unlock(&mem_mutex);
		return -EBUSY;
	}
	list_del(&r->list);
	mutex_unlock(&mem_mutex);

	mem_buf_put(r);
	aegean_rt_log("mem", "destroyed '%s'", name);
	return 0;
}
EXPORT_SYMBOL_GPL(aegean_mem_destroy);

int aegean_mem_open_fd(const char *name, struct aegean_rt_open_mem *out)
{
	struct mem_region *r;
	int fd;

	if (!name || !name[0] || !out)
		return -EINVAL;

	mutex_lock(&mem_mutex);
	r = mem_find_locked(name);
	if (!r) {
		mutex_unlock(&mem_mutex);
		return -ENOENT;
	}
	refcount_inc(&r->buf_refcnt);
	out->size = r->alloc_size;
	out->layout_ver = r->layout_ver;
	mutex_unlock(&mem_mutex);

	fd = anon_inode_getfd("[aegean-rt-mem]", &mem_fd_fops, r,
			      O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		mem_buf_put(r);
		return fd;
	}
	out->fd = fd;
	return 0;
}

u32 aegean_mem_count(void)
{
	struct mem_region *r;
	u32 cnt = 0;

	mutex_lock(&mem_mutex);
	list_for_each_entry(r, &mem_list, list)
		cnt++;
	mutex_unlock(&mem_mutex);
	return cnt;
}

void aegean_mem_dump(struct seq_file *m)
{
	struct mem_region *r;

	mutex_lock(&mem_mutex);
	seq_puts(m, "[Persistent Memory]\n");
	list_for_each_entry(r, &mem_list, list) {
		seq_printf(m, "  name=%-20s size=%-10zu ver=%-3u krefs=%u\n",
			   r->name, r->size, r->layout_ver, r->kernel_refcnt);
	}
	mutex_unlock(&mem_mutex);
}

int aegean_mem_init(void)
{
	return 0;
}

void aegean_mem_exit(void)
{
	struct mem_region *r, *tmp;

	mutex_lock(&mem_mutex);
	list_for_each_entry_safe(r, tmp, &mem_list, list) {
		list_del(&r->list);
		mem_buf_put(r);
	}
	mutex_unlock(&mem_mutex);
}
