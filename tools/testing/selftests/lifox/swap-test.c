// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define SENTINEL "LIFOX_PLAINTEXT_SENTINEL_V1"

static unsigned char *allocate_and_fill(size_t megabytes, uint64_t domain)
{
	size_t length = megabytes * 1024UL * 1024UL;
	unsigned char *memory = mmap(NULL, length, PROT_READ | PROT_WRITE,
				     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (memory == MAP_FAILED)
		return NULL;
	for (size_t offset = 0; offset < length; offset += 4096) {
		uint64_t *word = (uint64_t *)(memory + offset);
		memcpy(memory + offset, SENTINEL, sizeof(SENTINEL));
		for (size_t i = 8; i < 4096 / sizeof(*word); i++)
			word[i] = domain ^ (offset >> 12) ^ (i * 0x9e3779b97f4a7c15ULL);
	}
	return memory;
}

static int verify(unsigned char *memory, size_t megabytes, uint64_t domain)
{
	size_t length = megabytes * 1024UL * 1024UL;
	for (size_t offset = 0; offset < length; offset += 4096) {
		uint64_t *word = (uint64_t *)(memory + offset);
		if (memcmp(memory + offset, SENTINEL, sizeof(SENTINEL)) != 0)
			return 1;
		for (size_t i = 8; i < 4096 / sizeof(*word); i++)
			if (word[i] != (domain ^ (offset >> 12) ^
					(i * 0x9e3779b97f4a7c15ULL)))
				return 1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	size_t parent_mb = argc > 1 ? strtoul(argv[1], NULL, 10) : 112;
	size_t child_mb = argc > 2 ? strtoul(argv[2], NULL, 10) : 112;
	unsigned char *parent, *child;
	pid_t pid;
	int status;

	if (!parent_mb || parent_mb > 1024 || !child_mb || child_mb > 1024)
		return 2;
	parent = allocate_and_fill(parent_mb, 0x504152454e54ULL);
	if (!parent) {
		perror("parent mmap");
		return 1;
	}
	pid = fork();
	if (pid < 0)
		return 1;
	if (pid == 0) {
		child = allocate_and_fill(child_mb, 0x4348494c44ULL);
		if (!child)
			_exit(2);
		usleep(4000000);
		_exit(verify(child, child_mb, 0x4348494c44ULL));
	}
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0) {
		fprintf(stderr, "pressure child failed: %#x\n", status);
		return 1;
	}
	if (verify(parent, parent_mb, 0x504152454e54ULL)) {
		fprintf(stderr, "swap data corruption detected\n");
		return 1;
	}
	printf("LIFOX_SWAP_DATA_TEST=PASS parent=%zuMiB child=%zuMiB\n",
	       parent_mb, child_mb);
	return 0;
}
