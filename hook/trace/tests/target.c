#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

int main(void)
{
	int fd = open("/dev/null", O_WRONLY);
	char buf[8] = "aegean";

	if (fd < 0)
		return 1;
	if (write(fd, buf, 6) != 6) {
		close(fd);
		return 1;
	}
	close(fd);
	puts("trace_hook_target ok");
	return 0;
}
