# SPDX-License-Identifier: GPL-2.0
KDIR    ?= /lib/modules/$(shell uname -r)/build
PWD     := $(shell pwd)
BUILD   ?= $(abspath $(PWD)/../../build/hook/user)
SYMVERS ?= $(abspath $(PWD)/../../build/core/Module.symvers)
CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra -fPIC -I$(PWD)/../../include

.PHONY: all module libs tests clean test

all: module libs tests

module:
	@mkdir -p $(BUILD)
	$(MAKE) -C $(KDIR) M=$(PWD) MO=$(BUILD) \
		KBUILD_EXTRA_SYMBOLS=$(SYMVERS) modules

libs: $(BUILD)/libaegean_hook_user.so

$(BUILD)/libaegean_hook_user.so: user_tramp.c ../../include/hooks/user.h ../../include/aegean_rt_uapi.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -shared -o $@ user_tramp.c -ldl

tests: $(BUILD)/user_hook_target $(BUILD)/libuser_hook_policy.so

$(BUILD)/user_hook_target: tests/target.c
	@mkdir -p $(BUILD)
	$(CC) -O0 -g -Wall -Wextra -rdynamic -o $@ tests/target.c

$(BUILD)/libuser_hook_policy.so: tests/policy.c ../../include/hooks/user.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -shared -o $@ tests/policy.c

clean:
	rm -rf $(BUILD)

test: all
	@python3 $(PWD)/tests/run_user_test.py
