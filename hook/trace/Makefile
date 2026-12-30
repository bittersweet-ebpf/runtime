# SPDX-License-Identifier: GPL-2.0
KDIR    ?= /lib/modules/$(shell uname -r)/build
PWD     := $(shell pwd)
BUILD   ?= $(abspath $(PWD)/../../build/hook/trace)
SYMVERS ?= $(abspath $(PWD)/../../build/core/Module.symvers)

.PHONY: all module tests clean test

all: module tests

module:
	@mkdir -p $(BUILD)
	$(MAKE) -C $(KDIR) M=$(PWD) MO=$(BUILD) \
		KBUILD_EXTRA_SYMBOLS=$(SYMVERS) modules

tests: $(BUILD)/trace_hook_target

$(BUILD)/trace_hook_target: tests/target.c
	@mkdir -p $(BUILD)
	$(CC) -O2 -g -Wall -Wextra -o $@ tests/target.c

clean:
	rm -rf $(BUILD)

test: all
	@python3 $(PWD)/tests/run_trace_test.py
