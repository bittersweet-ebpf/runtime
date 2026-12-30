# SPDX-License-Identifier: GPL-2.0
KDIR    ?= /lib/modules/$(shell uname -r)/build
PWD     := $(shell pwd)
BUILD   := $(PWD)/build
SYMVERS := $(BUILD)/core/Module.symvers

.PHONY: all core user hooks tests clean test unload

all: core user hooks tests

core:
	@mkdir -p $(BUILD)/core/state
	$(MAKE) -C $(KDIR) M=$(PWD)/core MO=$(BUILD)/core modules

user:
	@mkdir -p $(BUILD)/user
	$(MAKE) -C $(PWD)/user BUILD=$(BUILD)/user

hooks: core
	@mkdir -p $(BUILD)/hook/user $(BUILD)/hook/trace
	$(MAKE) -C $(PWD)/hook/user BUILD=$(BUILD)/hook/user SYMVERS=$(SYMVERS)
	$(MAKE) -C $(PWD)/hook/trace BUILD=$(BUILD)/hook/trace SYMVERS=$(SYMVERS)

tests: core
	@mkdir -p $(BUILD)/tests
	$(MAKE) -C $(KDIR) M=$(PWD)/tests MO=$(BUILD)/tests \
		KBUILD_EXTRA_SYMBOLS=$(SYMVERS) modules

clean:
	rm -rf $(BUILD)

unload:
	@if [ "$$(id -u)" -ne 0 ]; then sudo $(MAKE) unload; exit $$?; fi
	@for m in test_policy_v2 test_policy_v1 test_hook_demo trace_kpolicy user_kpolicy aegean_hook_trace aegean_hook_user aegean_rt; do \
		if lsmod | awk '{print $$1}' | grep -qx $$m; then \
			rmmod $$m && echo "$$m unloaded"; \
		fi; \
	done

test: all
	sudo python3 $(PWD)/tests/run_tests.py
	sudo python3 $(PWD)/hook/user/tests/run_user_test.py
	sudo python3 $(PWD)/hook/trace/tests/run_trace_test.py
