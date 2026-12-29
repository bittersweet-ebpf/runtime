// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "aegean_rt: " fmt

#include <linux/anon_inodes.h>
#include <linux/atomic.h>
#include <linux/err.h>
#include <linux/export.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/log2.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/poll.h>
#include <linux/refcount.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/vmalloc.h>
#include <linux/wait.h>

#include "../internal.h"

#define RB_MIN_SIZE	PAGE_SIZE
#define RB_MAX_SIZE	(64U * 1024U * 1024U)

struct aegean_ringbuf {
	struct list_head        list;
	char                    name[AEGEAN_RT_NAME_MAX];
	u32                     data_size;
	u32                     direction;
	size_t                  map_size;
	void                   *mem; /* vmalloc_user(PAGE_SIZE + data_size) */
	struct aegean_rt_rb_hdr *hdr;
	u8                     *data;
	spinlock_t              lock;
	wait_queue_head_t       wq;
	refcount_t              refcnt;
	bool                    destroyed;
};

static DEFINE_MUTEX(rb_mutex);
static LIST_HEAD(rb_list);

static void rb_put(struct aegean_ringbuf *rb)
{
	if (refcount_dec_and_test(&rb->refcnt)) {
		vfree(rb->mem);
		kfree(rb);
	}
}

static int rb_fd_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct aegean_ringbuf *rb = file->private_data;
	unsigned long len = vma->vm_end - vma->vm_start;

	if (vma->vm_pgoff != 0 || len > rb->map_size)
		return -EINVAL;

	return remap_vmalloc_range(vma, rb->mem, 0);
}

static __poll_t rb_fd_poll(struct file *file, poll_table *wait)
{
	struct aegean_ringbuf *rb = file->private_data;
	__poll_t mask = 0;
	u64 prod, cons;

	poll_wait(file, &rb->wq, wait);
	if (READ_ONCE(rb->destroyed))
		return EPOLLHUP;

	prod = smp_load_acquire(&rb->hdr->prod_pos);
	cons = smp_load_acquire(&rb->hdr->cons_pos);

	if (rb->direction == AEGEAN_RT_RB_K2U) {
		if (prod != cons)
			mask |= EPOLLIN | EPOLLRDNORM;
	} else {
		if (prod - cons < rb->data_size)
			mask |= EPOLLOUT | EPOLLWRNORM;
	}
	return mask;
}

static int rb_fd_release(struct inode *inode, struct file *file)
{
	struct aegean_ringbuf *rb = file->private_data;

	if (rb)
		rb_put(rb);
	return 0;
}

static const struct file_operations rb_fd_fops = {
	.owner   = THIS_MODULE,
	.mmap    = rb_fd_mmap,
	.poll    = rb_fd_poll,
	.release = rb_fd_release,
};

static struct aegean_ringbuf *rb_find_locked(const char *name)
{
	struct aegean_ringbuf *rb;

	list_for_each_entry(rb, &rb_list, list) {
		if (!strcmp(rb->name, name))
			return rb;
	}
	return NULL;
}

struct aegean_ringbuf *aegean_rb_create(const char *name, u32 data_size,
					u32 direction)
{
	struct aegean_ringbuf *rb;
	size_t map_size;

	if (!name || !name[0])
		return ERR_PTR(-EINVAL);
	if (strnlen(name, AEGEAN_RT_NAME_MAX) >= AEGEAN_RT_NAME_MAX)
		return ERR_PTR(-ENAMETOOLONG);
	if (data_size < RB_MIN_SIZE || data_size > RB_MAX_SIZE ||
	    !is_power_of_2(data_size))
		return ERR_PTR(-EINVAL);
	if (direction != AEGEAN_RT_RB_K2U && direction != AEGEAN_RT_RB_U2K)
		return ERR_PTR(-EINVAL);

	mutex_lock(&rb_mutex);
	if (rb_find_locked(name)) {
		mutex_unlock(&rb_mutex);
		return ERR_PTR(-EEXIST);
	}

	rb = kzalloc(sizeof(*rb), GFP_KERNEL);
	if (!rb) {
		mutex_unlock(&rb_mutex);
		return ERR_PTR(-ENOMEM);
	}

	map_size = PAGE_SIZE + (size_t)data_size;
	rb->mem = vmalloc_user(map_size);
	if (!rb->mem) {
		kfree(rb);
		mutex_unlock(&rb_mutex);
		return ERR_PTR(-ENOMEM);
	}

	strscpy(rb->name, name, sizeof(rb->name));
	rb->data_size = data_size;
	rb->direction = direction;
	rb->map_size = map_size;
	rb->hdr = (struct aegean_rt_rb_hdr *)rb->mem;
	rb->data = (u8 *)rb->mem + PAGE_SIZE;

	rb->hdr->magic = AEGEAN_RT_RB_MAGIC;
	rb->hdr->version = AEGEAN_RT_ABI_VERSION;
	rb->hdr->direction = direction;
	rb->hdr->data_size = data_size;
	rb->hdr->mask = data_size - 1U;

	spin_lock_init(&rb->lock);
	init_waitqueue_head(&rb->wq);
	refcount_set(&rb->refcnt, 1);

	list_add_tail(&rb->list, &rb_list);
	mutex_unlock(&rb_mutex);
	return rb;
}
EXPORT_SYMBOL_GPL(aegean_rb_create);

int aegean_rb_submit(struct aegean_ringbuf *rb, const void *data, u32 len,
		     u32 flags)
{
	struct aegean_rt_rb_rec_hdr *rec;
	unsigned long irqflags;
	u32 rec_size, tail_space, off;
	u64 prod, cons, used, need;
	bool was_empty;

	if (IS_ERR_OR_NULL(rb) || !data || len == 0)
		return -EINVAL;
	if (rb->direction != AEGEAN_RT_RB_K2U)
		return -EINVAL;
	if (len > rb->data_size - sizeof(*rec))
		return -EMSGSIZE;

	rec_size = ALIGN(sizeof(*rec) + len, 8U);

	spin_lock_irqsave(&rb->lock, irqflags);
	if (unlikely(rb->destroyed)) {
		spin_unlock_irqrestore(&rb->lock, irqflags);
		return -ESHUTDOWN;
	}

	prod = rb->hdr->prod_pos;
	cons = smp_load_acquire(&rb->hdr->cons_pos);
	was_empty = (prod == cons);
	used = prod - cons;
	off = (u32)(prod & rb->hdr->mask);
	tail_space = rb->data_size - off;

	/* Wrap with padding record if payload does not fit contiguously */
	if (tail_space < rec_size) {
		need = (u64)tail_space + rec_size;
		if (used + need > rb->data_size) {
			rb->hdr->drops++;
			spin_unlock_irqrestore(&rb->lock, irqflags);
			return -ENOSPC;
		}
		rec = (struct aegean_rt_rb_rec_hdr *)(rb->data + off);
		rec->len = tail_space - sizeof(*rec);
		rec->flags = AEGEAN_RT_RB_REC_PAD;
		prod += tail_space;
		off = 0;
	} else {
		if (used + rec_size > rb->data_size) {
			rb->hdr->drops++;
			spin_unlock_irqrestore(&rb->lock, irqflags);
			return -ENOSPC;
		}
	}

	rec = (struct aegean_rt_rb_rec_hdr *)(rb->data + off);
	rec->len = len;
	rec->flags = 0;
	memcpy(rec + 1, data, len);

	smp_store_release(&rb->hdr->prod_pos, prod + rec_size);
	spin_unlock_irqrestore(&rb->lock, irqflags);

	if ((flags == AEGEAN_RB_F_FORCE_WAKEUP) ||
	    (flags == AEGEAN_RB_F_AUTO_WAKEUP && was_empty))
		wake_up_interruptible_poll(&rb->wq, EPOLLIN | EPOLLRDNORM);

	return 0;
}
EXPORT_SYMBOL_GPL(aegean_rb_submit);

int aegean_rb_consume(struct aegean_ringbuf *rb, aegean_rb_consume_fn fn,
		      void *ctx, u32 max_records)
{
	unsigned long irqflags;
	u64 prod, cons;
	int consumed = 0;

	if (IS_ERR_OR_NULL(rb) || !fn || rb->direction != AEGEAN_RT_RB_U2K)
		return -EINVAL;

	spin_lock_irqsave(&rb->lock, irqflags);
	prod = smp_load_acquire(&rb->hdr->prod_pos);
	cons = rb->hdr->cons_pos;

	if (prod < cons || prod - cons > rb->data_size) {
		spin_unlock_irqrestore(&rb->lock, irqflags);
		return -EPROTO;
	}

	while (cons < prod && (max_records == 0 || (u32)consumed < max_records)) {
		u32 off = (u32)(cons & rb->hdr->mask);
		struct aegean_rt_rb_rec_hdr *rec;
		u32 rec_size;

		if (rb->data_size - off < sizeof(*rec)) {
			spin_unlock_irqrestore(&rb->lock, irqflags);
			return -EPROTO;
		}

		rec = (struct aegean_rt_rb_rec_hdr *)(rb->data + off);
		rec_size = ALIGN(sizeof(*rec) + rec->len, 8U);
		if (rec_size > rb->data_size - off || cons + rec_size > prod) {
			spin_unlock_irqrestore(&rb->lock, irqflags);
			return -EPROTO;
		}

		if (!(rec->flags & AEGEAN_RT_RB_REC_PAD)) {
			fn(rec + 1, rec->len, ctx);
			consumed++;
		}
		cons += rec_size;
	}

	smp_store_release(&rb->hdr->cons_pos, cons);
	spin_unlock_irqrestore(&rb->lock, irqflags);

	if (consumed > 0)
		wake_up_interruptible_poll(&rb->wq, EPOLLOUT | EPOLLWRNORM);
	return consumed;
}
EXPORT_SYMBOL_GPL(aegean_rb_consume);

void aegean_rb_destroy(struct aegean_ringbuf *rb)
{
	unsigned long irqflags;

	if (IS_ERR_OR_NULL(rb))
		return;

	mutex_lock(&rb_mutex);
	if (!list_empty(&rb->list))
		list_del_init(&rb->list);
	mutex_unlock(&rb_mutex);

	spin_lock_irqsave(&rb->lock, irqflags);
	WRITE_ONCE(rb->destroyed, true);
	spin_unlock_irqrestore(&rb->lock, irqflags);

	wake_up_interruptible_poll(&rb->wq, EPOLLIN | EPOLLOUT | EPOLLHUP);
	rb_put(rb);
}
EXPORT_SYMBOL_GPL(aegean_rb_destroy);

int aegean_rb_open_fd(const char *name, struct aegean_rt_open_rb *out)
{
	struct aegean_ringbuf *rb;
	int fd;

	if (!name || !name[0] || !out)
		return -EINVAL;

	mutex_lock(&rb_mutex);
	rb = rb_find_locked(name);
	if (!rb) {
		mutex_unlock(&rb_mutex);
		return -ENOENT;
	}
	refcount_inc(&rb->refcnt);
	out->map_size = rb->map_size;
	out->data_size = rb->data_size;
	out->direction = rb->direction;
	mutex_unlock(&rb_mutex);

	fd = anon_inode_getfd("[aegean-rt-rb]", &rb_fd_fops, rb,
			      O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		rb_put(rb);
		return fd;
	}
	out->fd = fd;
	return 0;
}

u32 aegean_rb_count(void)
{
	struct aegean_ringbuf *rb;
	u32 cnt = 0;

	mutex_lock(&rb_mutex);
	list_for_each_entry(rb, &rb_list, list)
		cnt++;
	mutex_unlock(&rb_mutex);
	return cnt;
}

void aegean_rb_dump(struct seq_file *m)
{
	struct aegean_ringbuf *rb;

	mutex_lock(&rb_mutex);
	seq_puts(m, "[RingBufs]\n");
	list_for_each_entry(rb, &rb_list, list) {
		seq_printf(m, "  name=%-20s dir=%-3s size=%-8u prod=%-10llu cons=%-10llu drops=%llu\n",
			   rb->name,
			   rb->direction == AEGEAN_RT_RB_K2U ? "K2U" : "U2K",
			   rb->data_size,
			   READ_ONCE(rb->hdr->prod_pos),
			   READ_ONCE(rb->hdr->cons_pos),
			   READ_ONCE(rb->hdr->drops));
	}
	mutex_unlock(&rb_mutex);
}

int aegean_rb_init(void)
{
	return 0;
}

void aegean_rb_exit(void)
{
	struct aegean_ringbuf *rb, *tmp;

	mutex_lock(&rb_mutex);
	list_for_each_entry_safe(rb, tmp, &rb_list, list) {
		list_del_init(&rb->list);
		WRITE_ONCE(rb->destroyed, true);
		rb_put(rb);
	}
	mutex_unlock(&rb_mutex);
}
