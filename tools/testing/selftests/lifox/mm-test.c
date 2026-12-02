// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define PR_LIFOX_MEM_SET_WEIGHT 82
#define PR_LIFOX_MEM_GET_STATUS 83
struct lifox_mem_status {
	uint64_t held_pages, budget_pages;
	uint32_t ring, weight, node_count, mode, reserved[2];
};

static int read_status(struct lifox_mem_status *status)
{
	memset(status, 0, sizeof(*status));
	return prctl(PR_LIFOX_MEM_GET_STATUS, (unsigned long)status, 0, 0, 0);
}

int main(int argc, char **argv)
{
	struct lifox_mem_status before, after;
	size_t length = 4 * 1024 * 1024;
	unsigned char *mapping;
	pid_t child;
	int status;

	if (read_status(&before) || before.ring != 3 || !before.weight ||
	    !before.budget_pages || !before.node_count) {
		perror("PR_LIFOX_MEM_GET_STATUS");
		return 1;
	}
	if (argc == 2 && strcmp(argv[1], "--child") == 0) {
		printf("LIFOX_MM_CHILD=PASS ring=%u weight=%u nodes=%u\n",
		       before.ring, before.weight, before.node_count);
		return 0;
	}
	if (prctl(PR_LIFOX_MEM_SET_WEIGHT, 50UL, 0, 0, 0) || read_status(&after) ||
	    after.weight != 50) {
		perror("PR_LIFOX_MEM_SET_WEIGHT");
		return 1;
	}
	mapping = mmap(NULL, length, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (mapping == MAP_FAILED)
		return 1;
	for (size_t i = 0; i < length; i += 4096)
		mapping[i] = (unsigned char)(i / 4096);
	for (size_t i = 0; i < length; i += 4096)
		if (mapping[i] != (unsigned char)(i / 4096))
			return 1;
	munmap(mapping, length);
	child = fork();
	if (child < 0)
		return 1;
	if (child == 0) {
		execl("/tests/lifox-mm-test", "lifox-mm-test", "--child", (char *)NULL);
		_exit(127);
	}
	if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0)
		return 1;
	printf("LIFOX_MM_TEST=PASS held=%llu budget=%llu nodes=%u mode=%u\n",
	       (unsigned long long)after.held_pages,
	       (unsigned long long)after.budget_pages, after.node_count, after.mode);
	return 0;
}
