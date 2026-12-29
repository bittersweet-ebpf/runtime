# SPDX-License-Identifier: GPL-2.0
CC     ?= gcc
BUILD  ?= ../build/user
CFLAGS ?= -O2 -Wall -Wextra -I../include

.PHONY: all clean

all: $(BUILD)/aegean_user

$(BUILD)/aegean_user: aegean_user.c ../include/aegean_rt_uapi.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ aegean_user.c

clean:
	rm -rf $(BUILD)
