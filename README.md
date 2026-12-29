# Minimal Aegean Runtime

Minimal, domain-neutral kernel offloading runtime on unmodified Linux (zero kernel patches, zero eBPF dependency).

## Architecture (Three Pillars)

1. **Policy Lifecycle (`core/lifecycle.c`)**: lock-free single-pointer RCU attachment, zero-stall live swap (`aegean_attach` / `aegean_detach`), `percpu_ref` draining, and minimal 3-callback backend registration (`attach` / `detach` / `matches`) with `aegean_enter` / `aegean_exit` hot-path primitives.
2. **External State & IPC (`core/state/`)**:
   - `mem.c`: named persistent `vmalloc_user` shared memory with `layout_ver` check and `mmap`.
   - `obj_storage.c`: external `rhashtable` object storage (`TASK`/`SK`/`INODE`/`CGRP`) with lazy native destructor probes.
   - `slab.c`: `softirq`-safe bounded per-CPU object pool.
   - `ringbuf.c`: bidirectional (`K2U`/`U2K`) zero-copy `mmap` + `epoll` ring buffer.
3. **Fault Isolation (`core/async.c`, `core/ctl.c`)**:
   - Policy-bound `aegean_timer` (`SOFTIRQ` and `SLEEPABLE`) and `aegean_work` auto-draining.
   - `/dev/aegean_rt` control device with FD-bound auto-detach on daemon exit/`SIGKILL`, live stats, and built-in structured kernel log stream (`__aegean_log`).

## Build & Run

```bash
# Build runtime kernel module, user loader/monitor, and test modules
make -C runtime all

# Run full automated end-to-end tests (includes Ctrl+C unload and dmesg check)
make -C runtime test

# Interactive launch with user loader (prints live logs & stats; Ctrl+C unloads all)
sudo runtime/build/user/aegean_user \
  --runtime runtime/build/core/aegean_rt.ko \
  --hook runtime/build/tests/test_hook_demo.ko \
  --policy runtime/build/tests/test_policy_v1.ko
```
