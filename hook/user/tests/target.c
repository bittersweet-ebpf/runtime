/* Target process for the user-domain hook tests. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline))
uint64_t user_hook_target(uint64_t a, uint64_t b)
{
	return a + b + 1;
}

int main(int argc, char **argv)
{
	int n = (argc > 1) ? atoi(argv[1]) : 1000;
	uint64_t acc = 0;
	int i;

	for (i = 0; i < n; i++)
		acc += user_hook_target((uint64_t)i, 3);
	printf("acc=%llu n=%d\n", (unsigned long long)acc, n);
	return acc == 0 ? 1 : 0;
}
