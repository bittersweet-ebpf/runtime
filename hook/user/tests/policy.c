/* Userspace policy: count uprobe/uretprobe hits on user_hook_target. */
#include <stdint.h>
#include <stdio.h>

#include "hooks/user.h"

static uint64_t g_entry_hits;
static uint64_t g_exit_hits;
static uint64_t g_last_sum;

static void on_entry(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
		     uint64_t a4, uint64_t a5)
{
	(void)a2;
	(void)a3;
	(void)a4;
	(void)a5;
	g_entry_hits++;
	g_last_sum = a0 + a1;
}

static void on_exit(uint64_t ret)
{
	g_exit_hits++;
	(void)ret;
}

static int on_init(void *shm, size_t shm_size)
{
	(void)shm;
	(void)shm_size;
	return 0;
}

static void on_fini(void)
{
	printf("entry_hits=%llu exit_hits=%llu last_sum=%llu\n",
	       (unsigned long long)g_entry_hits,
	       (unsigned long long)g_exit_hits,
	       (unsigned long long)g_last_sum);
}

static const struct aegean_user_probe probes[] = {
	{
		.symbol   = "user_hook_target",
		.on_entry = on_entry,
		.on_exit  = on_exit,
	},
};

const struct aegean_user_policy aegean_user_policy = {
	.name      = "user_hook_test",
	.shm_name  = NULL,
	.on_init   = on_init,
	.on_fini   = on_fini,
	.probes    = probes,
	.nr_probes = 1,
};
