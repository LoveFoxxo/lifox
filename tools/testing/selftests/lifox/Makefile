# SPDX-License-Identifier: GPL-2.0-only
CC ?= cc
CFLAGS ?= -O2 -g
CFLAGS += -Wall -Wextra -Werror -Wformat=2
LDFLAGS ?=

.PHONY: all clean
all: lifox-mm-test lifox-swap-test

lifox-mm-test: mm-test.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<
lifox-swap-test: swap-test.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

clean:
	rm -f lifox-mm-test lifox-swap-test
