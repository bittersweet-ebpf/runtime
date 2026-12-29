/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _AEGEAN_RT_UAPI_H_
#define _AEGEAN_RT_UAPI_H_

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/types.h>
#else
#include <stdint.h>
#include <sys/ioctl.h>
typedef uint8_t  __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;
typedef int32_t  __s32;
typedef int64_t  __s64;
#endif

#define AEGEAN_RT_DEV_PATH		"/dev/aegean_rt"
#define AEGEAN_RT_NAME_MAX		64U
#define AEGEAN_RT_LOG_RB_NAME		"__aegean_log"
#define AEGEAN_RT_MAX_POINTS_INFO	64U
#define AEGEAN_RT_MAX_BACKENDS_INFO	32U

/* ==================== RingBuf shared memory layout ==================== */

#define AEGEAN_RT_RB_MAGIC		0x41454752U /* "AEGR" */
#define AEGEAN_RT_RB_K2U		1U
#define AEGEAN_RT_RB_U2K		2U
#define AEGEAN_RT_RB_REC_PAD		0x01U

struct aegean_rt_rb_hdr {
	__u32 magic;
	__u32 version;
	__u32 direction;
	__u32 data_size;
	__u32 mask;
	__u32 reserved0[11];
	/* Cache line 1 (offset 64): producer owned */
	__u64 prod_pos;
	__u64 drops;
	__u64 reserved1[6];
	/* Cache line 2 (offset 128): consumer owned */
	__u64 cons_pos;
	__u64 reserved2[7];
};

struct aegean_rt_rb_rec_hdr {
	__u32 len;
	__u32 flags;
};

/* ==================== Log record format (in __aegean_log) ==================== */

#define AEGEAN_RT_LOG_MSG_MAX		192U

struct aegean_rt_log_rec {
	__u64 ts_ns;
	__u32 cpu;
	__u32 pid;
	char  tag[16];
	char  msg[AEGEAN_RT_LOG_MSG_MAX];
};

/* ==================== Control plane ioctl structs ==================== */

struct aegean_rt_point_info {
	char  name[AEGEAN_RT_NAME_MAX];
	char  backend_name[AEGEAN_RT_NAME_MAX];
	__u32 type;
	__u32 active;
	__u64 invocations;
	__u64 replacements;
};

struct aegean_rt_backend_info {
	char  name[AEGEAN_RT_NAME_MAX];
	__u32 type;
	__u32 active_points;
};

struct aegean_rt_stats {
	__u32 backend_count;
	__u32 point_count;
	__u32 mem_count;
	__u32 obj_storage_count;
	__u32 slab_count;
	__u32 ringbuf_count;
	__u32 active_timers;
	__u32 active_works;
	__u32 active_fd_links;
	__u32 reserved;
	__u64 total_invocations;
	__u64 total_replacements;
	__u64 total_auto_detaches;
	struct aegean_rt_backend_info backends[AEGEAN_RT_MAX_BACKENDS_INFO];
	struct aegean_rt_point_info   points[AEGEAN_RT_MAX_POINTS_INFO];
};

struct aegean_rt_bind_link {
	char  name[AEGEAN_RT_NAME_MAX];	/* Policy/point name */
	__s32 fd;			/* OUT: anonymous FD */
};

struct aegean_rt_open_mem {
	char  name[AEGEAN_RT_NAME_MAX];
	__u64 size;			/* OUT: mapped size */
	__u32 layout_ver;		/* OUT */
	__s32 fd;			/* OUT: mmap-able FD */
};

struct aegean_rt_open_rb {
	char  name[AEGEAN_RT_NAME_MAX];
	__u64 map_size;			/* OUT: PAGE_SIZE + data_size */
	__u32 data_size;		/* OUT */
	__u32 direction;		/* OUT */
	__s32 fd;			/* OUT: mmap + epoll FD */
};

struct aegean_rt_detach_req {
	char  name[AEGEAN_RT_NAME_MAX];
};

#define AEGEAN_RT_IOCTL_MAGIC		'A'

#define AEGEAN_RT_CTL_GET_STATS		_IOR(AEGEAN_RT_IOCTL_MAGIC,  1, struct aegean_rt_stats)
#define AEGEAN_RT_CTL_BIND_LINK		_IOWR(AEGEAN_RT_IOCTL_MAGIC, 2, struct aegean_rt_bind_link)
#define AEGEAN_RT_CTL_OPEN_MEM		_IOWR(AEGEAN_RT_IOCTL_MAGIC, 3, struct aegean_rt_open_mem)
#define AEGEAN_RT_CTL_OPEN_RINGBUF	_IOWR(AEGEAN_RT_IOCTL_MAGIC, 4, struct aegean_rt_open_rb)
#define AEGEAN_RT_CTL_DETACH_ONE	_IOW(AEGEAN_RT_IOCTL_MAGIC,  5, struct aegean_rt_detach_req)
#define AEGEAN_RT_CTL_DETACH_ALL	_IO(AEGEAN_RT_IOCTL_MAGIC,   6)

#endif /* _AEGEAN_RT_UAPI_H_ */
