// SPDX-License-Identifier: GPL-2.0
/*
 * aegean_user: Minimal Aegean Runtime loader, live log/stats monitor,
 * and Ctrl+C graceful unloader.
 *
 * Usage:
 *   sudo ./aegean_user --runtime aegean_rt.ko \
 *        [--hook hook1.ko ...] [--policy pol1.ko ...] \
 *        [--interval 1000] [--duration 0] [--no-bind]
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "aegean_rt_uapi.h"

#define MAX_MODS	32
#define MAX_LINKS	64

struct loaded_mod {
	char path[256];
	char name[64];
	bool loaded_by_us;
};

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig)
{
	(void)sig;
	g_stop = 1;
}

static uint64_t now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static void derive_mod_name(const char *path, char *out, size_t out_sz)
{
	const char *base = strrchr(path, '/');
	size_t len, i;

	base = base ? base + 1 : path;
	len = strlen(base);
	if (len > 3 && strcmp(base + len - 3, ".ko") == 0)
		len -= 3;
	if (len >= out_sz)
		len = out_sz - 1;
	for (i = 0; i < len; i++)
		out[i] = (base[i] == '-') ? '_' : base[i];
	out[len] = '\0';
}

static int load_kmod(const char *path, struct loaded_mod *m)
{
	int fd, ret;

	snprintf(m->path, sizeof(m->path), "%s", path);
	derive_mod_name(path, m->name, sizeof(m->name));
	m->loaded_by_us = false;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "[user] open %s failed: %s\n",
			path, strerror(errno));
		return -1;
	}

	ret = (int)syscall(__NR_finit_module, fd, "", 0);
	close(fd);
	if (ret == 0) {
		m->loaded_by_us = true;
		printf("[user] loaded module '%s' (%s)\n", m->name, path);
		fflush(stdout);
		return 0;
	}
	if (errno == EEXIST) {
		printf("[user] module '%s' already loaded (reusing)\n", m->name);
		fflush(stdout);
		return 0;
	}
	fprintf(stderr, "[user] finit_module '%s' failed: %s\n",
		m->name, strerror(errno));
	return -1;
}

static int unload_kmod(const char *name)
{
	int tries;

	for (tries = 0; tries < 20; tries++) {
		if (syscall(__NR_delete_module, name, 0) == 0) {
			printf("[user] unloaded module '%s'\n", name);
			fflush(stdout);
			return 0;
		}
		if (errno == ENOENT)
			return 0;
		if (errno == EAGAIN || errno == EBUSY) {
			usleep(50 * 1000);
			continue;
		}
		break;
	}
	fprintf(stderr, "[user] delete_module '%s' failed: %s\n",
		name, strerror(errno));
	return -1;
}

static void drain_logs(void *rb_mem)
{
	struct aegean_rt_rb_hdr *hdr = (struct aegean_rt_rb_hdr *)rb_mem;
	uint8_t *data = (uint8_t *)rb_mem + (size_t)sysconf(_SC_PAGESIZE);
	uint64_t prod, cons;

	prod = __atomic_load_n(&hdr->prod_pos, __ATOMIC_ACQUIRE);
	cons = hdr->cons_pos;

	while (cons < prod) {
		uint32_t off = (uint32_t)(cons & hdr->mask);
		struct aegean_rt_rb_rec_hdr *rec =
			(struct aegean_rt_rb_rec_hdr *)(data + off);
		uint32_t rec_size = (sizeof(*rec) + rec->len + 7U) & ~7U;

		if (!(rec->flags & AEGEAN_RT_RB_REC_PAD) &&
		    rec->len >= sizeof(struct aegean_rt_log_rec)) {
			const struct aegean_rt_log_rec *lr =
				(const struct aegean_rt_log_rec *)(rec + 1);
			double sec = (double)lr->ts_ns / 1e9;

			printf("[log %10.4f cpu=%u pid=%u %s] %s\n",
			       sec, lr->cpu, lr->pid, lr->tag, lr->msg);
		}
		cons += rec_size;
	}
	__atomic_store_n(&hdr->cons_pos, cons, __ATOMIC_RELEASE);
	fflush(stdout);
}

static int print_stats(int ctl_fd)
{
	struct aegean_rt_stats st;
	uint32_t i;

	memset(&st, 0, sizeof(st));
	if (ioctl(ctl_fd, AEGEAN_RT_CTL_GET_STATS, &st) < 0) {
		fprintf(stderr, "[user] GET_STATS failed: %s\n",
			strerror(errno));
		return -1;
	}

	printf("=== Aegean Runtime Stats ===\n");
	printf("  backends=%u policies=%u calls=%llu swaps=%llu auto_detaches=%llu\n",
	       st.backend_count, st.point_count,
	       (unsigned long long)st.total_invocations,
	       (unsigned long long)st.total_replacements,
	       (unsigned long long)st.total_auto_detaches);
	printf("  mem=%u obj_storage=%u slab=%u ringbuf=%u timers=%u works=%u fd_links=%u\n",
	       st.mem_count, st.obj_storage_count, st.slab_count,
	       st.ringbuf_count, st.active_timers, st.active_works,
	       st.active_fd_links);
	for (i = 0; i < st.backend_count && i < AEGEAN_RT_MAX_BACKENDS_INFO; i++) {
		printf("  [backend] type=%u name=%s active_policies=%u\n",
		       st.backends[i].type, st.backends[i].name,
		       st.backends[i].active_points);
	}
	for (i = 0; i < st.point_count && i < AEGEAN_RT_MAX_POINTS_INFO; i++) {
		printf("  [policy]  name=%s backend=%s calls=%llu swaps=%llu\n",
		       st.points[i].name, st.points[i].backend_name,
		       (unsigned long long)st.points[i].invocations,
		       (unsigned long long)st.points[i].replacements);
	}
	fflush(stdout);
	return 0;
}

static void bind_all_active_policies(int ctl_fd, int *link_fds, int *link_cnt)
{
	struct aegean_rt_stats st;
	uint32_t i;

	memset(&st, 0, sizeof(st));
	if (ioctl(ctl_fd, AEGEAN_RT_CTL_GET_STATS, &st) < 0)
		return;

	for (i = 0; i < st.point_count && i < AEGEAN_RT_MAX_POINTS_INFO; i++) {
		struct aegean_rt_bind_link req;

		if (*link_cnt >= MAX_LINKS)
			break;
		memset(&req, 0, sizeof(req));
		snprintf(req.name, sizeof(req.name), "%s", st.points[i].name);
		if (ioctl(ctl_fd, AEGEAN_RT_CTL_BIND_LINK, &req) == 0 &&
		    req.fd >= 0) {
			link_fds[(*link_cnt)++] = req.fd;
			printf("[user] bound FD link (fd=%d) to policy '%s'\n",
			       req.fd, req.name);
		}
	}
	fflush(stdout);
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s --runtime <aegean_rt.ko> [--hook <h.ko>]... [--policy <p.ko>]...\n"
		"          [--interval <ms>] [--duration <sec>] [--no-bind]\n",
		prog);
}

int main(int argc, char **argv)
{
	const char *rt_path = NULL;
	const char *hook_paths[MAX_MODS];
	const char *pol_paths[MAX_MODS];
	int n_hooks = 0, n_pols = 0;
	int interval_ms = 1000;
	int duration_sec = 0;
	bool bind_links = true;

	struct loaded_mod rt_mod;
	struct loaded_mod hook_mods[MAX_MODS];
	struct loaded_mod pol_mods[MAX_MODS];
	int loaded_hooks = 0, loaded_pols = 0;
	bool rt_ok = false;

	int ctl_fd = -1, rb_fd = -1, ep_fd = -1;
	void *rb_mem = MAP_FAILED;
	size_t rb_map_size = 0;
	int link_fds[MAX_LINKS];
	int link_cnt = 0;
	int rc = 0, i;

	static const struct option long_opts[] = {
		{"runtime",  required_argument, NULL, 'r'},
		{"hook",     required_argument, NULL, 'k'},
		{"policy",   required_argument, NULL, 'p'},
		{"interval", required_argument, NULL, 'i'},
		{"duration", required_argument, NULL, 'd'},
		{"no-bind",  no_argument,       NULL, 'n'},
		{"help",     no_argument,       NULL, 'h'},
		{NULL, 0, NULL, 0}
	};

	memset(&rt_mod, 0, sizeof(rt_mod));

	for (;;) {
		int c = getopt_long(argc, argv, "r:k:p:i:d:nh", long_opts, NULL);

		if (c == -1)
			break;
		switch (c) {
		case 'r':
			rt_path = optarg;
			break;
		case 'k':
			if (n_hooks < MAX_MODS)
				hook_paths[n_hooks++] = optarg;
			break;
		case 'p':
			if (n_pols < MAX_MODS)
				pol_paths[n_pols++] = optarg;
			break;
		case 'i':
			interval_ms = atoi(optarg);
			if (interval_ms < 100)
				interval_ms = 100;
			break;
		case 'd':
			duration_sec = atoi(optarg);
			break;
		case 'n':
			bind_links = false;
			break;
		default:
			usage(argv[0]);
			return (c == 'h') ? 0 : 1;
		}
	}

	if (!rt_path) {
		usage(argv[0]);
		return 1;
	}
	if (geteuid() != 0) {
		fprintf(stderr, "[user] must run as root (sudo)\n");
		return 1;
	}

	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_signal;
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);

	/* 1. Load runtime -> hooks -> policies */
	if (load_kmod(rt_path, &rt_mod) != 0)
		return 1;
	rt_ok = true;

	for (i = 0; i < n_hooks; i++) {
		if (load_kmod(hook_paths[i], &hook_mods[loaded_hooks]) != 0) {
			rc = 1;
			goto cleanup;
		}
		loaded_hooks++;
	}

	for (i = 0; i < n_pols; i++) {
		if (load_kmod(pol_paths[i], &pol_mods[loaded_pols]) != 0) {
			rc = 1;
			goto cleanup;
		}
		loaded_pols++;
	}

	/* 2. Open /dev/aegean_rt */
	for (i = 0; i < 20; i++) {
		ctl_fd = open(AEGEAN_RT_DEV_PATH, O_RDWR | O_CLOEXEC);
		if (ctl_fd >= 0)
			break;
		usleep(20 * 1000);
	}
	if (ctl_fd < 0) {
		fprintf(stderr, "[user] open %s failed: %s\n",
			AEGEAN_RT_DEV_PATH, strerror(errno));
		rc = 1;
		goto cleanup;
	}

	/* 3. Bind FD links for crash auto-detach */
	if (bind_links)
		bind_all_active_policies(ctl_fd, link_fds, &link_cnt);

	/* 4. Map kernel log ringbuf & attach epoll */
	struct aegean_rt_open_rb rb_req;

	memset(&rb_req, 0, sizeof(rb_req));
	snprintf(rb_req.name, sizeof(rb_req.name), "%s", AEGEAN_RT_LOG_RB_NAME);
	if (ioctl(ctl_fd, AEGEAN_RT_CTL_OPEN_RINGBUF, &rb_req) == 0 &&
	    rb_req.fd >= 0) {
		rb_fd = rb_req.fd;
		rb_map_size = (size_t)rb_req.map_size;
		rb_mem = mmap(NULL, rb_map_size, PROT_READ | PROT_WRITE,
			      MAP_SHARED, rb_fd, 0);
		if (rb_mem != MAP_FAILED) {
			ep_fd = epoll_create1(EPOLL_CLOEXEC);
			if (ep_fd >= 0) {
				struct epoll_event ev;

				ev.events = EPOLLIN;
				ev.data.fd = rb_fd;
				epoll_ctl(ep_fd, EPOLL_CTL_ADD, rb_fd, &ev);
			}
		}
	}

	printf("[user] runtime active (press Ctrl+C to unload all policies, hooks, and runtime)\n");
	fflush(stdout);

	uint64_t start_t = now_ms();
	uint64_t next_stats_t = start_t;

	while (!g_stop) {
		uint64_t now = now_ms();

		if (rb_mem != MAP_FAILED)
			drain_logs(rb_mem);

		if (now >= next_stats_t) {
			print_stats(ctl_fd);
			next_stats_t = now + (uint64_t)interval_ms;
		}

		if (duration_sec > 0 &&
		    (now - start_t) >= (uint64_t)duration_sec * 1000ULL)
			break;

		int wait_ms = (next_stats_t > now) ? (int)(next_stats_t - now) : 50;
		if (wait_ms > 200)
			wait_ms = 200;

		if (ep_fd >= 0) {
			struct epoll_event ev;
			int n = epoll_wait(ep_fd, &ev, 1, wait_ms);

			if (n > 0 && rb_mem != MAP_FAILED)
				drain_logs(rb_mem);
		} else {
			usleep((useconds_t)wait_ms * 1000U);
		}
	}

	printf("\n[user] received shutdown signal, unloading policies, hooks, and runtime...\n");
	fflush(stdout);

	if (rb_mem != MAP_FAILED)
		drain_logs(rb_mem);
	if (ctl_fd >= 0)
		print_stats(ctl_fd);

cleanup:
	/* Release FD links first (auto-detaches bound policies cleanly) */
	for (i = 0; i < link_cnt; i++)
		close(link_fds[i]);

	/* Ensure all remaining policies are detached before rmmod */
	if (ctl_fd >= 0)
		ioctl(ctl_fd, AEGEAN_RT_CTL_DETACH_ALL);

	if (rb_mem != MAP_FAILED) {
		drain_logs(rb_mem);
		munmap(rb_mem, rb_map_size);
	}
	if (ep_fd >= 0)
		close(ep_fd);
	if (rb_fd >= 0)
		close(rb_fd);
	if (ctl_fd >= 0)
		close(ctl_fd);

	/* Unload in strict reverse order: policies -> hooks -> runtime */
	for (i = loaded_pols - 1; i >= 0; i--) {
		if (pol_mods[i].loaded_by_us) {
			if (unload_kmod(pol_mods[i].name) != 0)
				rc = 1;
		}
	}
	for (i = loaded_hooks - 1; i >= 0; i--) {
		if (hook_mods[i].loaded_by_us) {
			if (unload_kmod(hook_mods[i].name) != 0)
				rc = 1;
		}
	}
	if (rt_ok && rt_mod.loaded_by_us) {
		if (unload_kmod(rt_mod.name) != 0)
			rc = 1;
	}

	printf("[user] shutdown complete (rc=%d)\n", rc);
	fflush(stdout);
	return rc;
}
