# Aegean Runtime Guidelines

## 1. 红线

1. **Stock 内核 & 零 eBPF**：只调用宿主机 `Module.symvers` 导出符号，严禁改内核源码，严禁依赖任何 eBPF 入口、syscall、helper/kfunc 或 libbpf。
2. **Hook 由 Runtime 提供，用户只写 Policy**：不向外部用户开放自写 Hook Backend；Backend 注册（`attach`/`detach`/`matches`、`aegean_enter`/`aegean_exit`）仅作为 Runtime 内部模块解耦接口。
3. **极简核心（`core/`）**：只保留生命周期与热替换、外部状态（`mem`/`obj`/`slab`/`ringbuf`）、托管异步与 FD 自愈；严禁写入子系统逻辑、协议解析或多策略仲裁。

## 2. Hook 域划分与演进（Disjoint Ownership）

- **唯一切分铁律**：只按**被修改的底层对象（内核结构体 / 函数指针表 / 目标指令页）**切分，不按上层业务切分。
- **当前 6 域**：
  - `socket`：`struct sock` / `proto` / `proto_ops` / kTLS ULP
  - `packet`：`struct net_device`（`rx_handler`、`Qdisc`）/ Netfilter / LWT
  - `fs`：`struct inode` / `super_block` / `file_operations` / `fsnotify`
  - `mm`：自管 `vm_area_struct` / `shrinker`
  - `trace`：**内核态**代码与事件（`ftrace` 含 `IPMODIFY`、`kprobe`、`tracepoint`、`perf_event`）
  - `user`：**用户进程**代码入口（统一独占 `(inode, offset)`，内部仲裁用户态 5B 原生跳板与内核 `uprobe_register` fallback，含 PLT/libc 包装）
- **合并与细分**：
  - **必须合并**：改写同一结构体、函数表或同一条指令的挂点必须同域互斥/分流（防止跨模块悬垂指针与指令踩踏）。
  - **按需细分 / 扩展**：操作对象零交集时可垂直拆出子域模块，或横向新增独立子系统域（如 `blk`/`power`/`sched`）。
  - **拆分对 Policy 透明**：Hook ID 采用两级编码 `AEGEAN_HOOK_ID(domain, kind)`，Core 用动态链表管理后端（不设固定小上限）；拆 `.ko` 不得破坏已有 `desc.type` 与回调 ABI。

## 3. 接口、状态与权限

1. **契约分层**：对外仅公开 `include/aegean_rt.h` + `include/hooks/<domain>.h`；Backend 注册接口收归内部头文件。
2. **复用 Core 状态**：跨态共享 Map 与事件流统一复用 `aegean_mem` / `aegean_ringbuf`，禁止域内重复自建共享内存字符设备。
3. **权限边界**：`/dev/aegean_rt` 保持 `0600`（root only）；`user` 域非特权进程通过 `aegean_user` 传递匿名 FD（继承或 `SCM_RIGHTS`）进行零拷贝 `mmap`。

## 4. 交付标准

- 活跃路径无损检视、`detach` 完整还原原指针/机器码；支持不断流在线热替换与无锁在途排空。
- 同步更新对应 `include/hooks/<domain>.h` 上下文注释与 `docs/hook.md`。
- `make -C runtime all && make -C runtime test` 通过，零新增编译告警，卸载无泄漏且 `dmesg` 无 `BUG`/`WARNING`/`Call Trace`/`KASAN`。
