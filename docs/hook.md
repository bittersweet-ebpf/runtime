切分 **Disjoint Ownership（互不相交所有权）** 只需要守住一条唯一铁律：

> **凡是修改同一个内核结构体或同一张全局函数指针表（如 `struct sock`/`struct proto`、`struct net_device`、`ftrace IPMODIFY`）的挂点，必须归属同一个域后端；不按“上层业务（缓存/安全/监控）”切，只按“被修改的 Linux 内核对象”切。**

---

### 一、按 Linux 内核对象切出的 5 个互不相交域

| 域 Backend | 独占拥有的 Linux 核心对象 / 函数表 | 承接的典型能力 | 零交集保证 |
| :--- | :--- | :--- | :--- |
| **1. `socket` 域** | `struct sock`、`struct proto`（`tcp_prot`/`udp_prot`）、`struct proto_ops`、kTLS ULP | TCP/kTLS 流缓存（`stream`）、UDP 回包（`dgram`）、容器连接/sockopt 拦截与改写（`cgrp_sock`）、`reuseport` | 全局只有本域修改套接字回调表；`connect`/`setsockopt` 与 `recvmsg`/`sendmsg` 在同一层按字段分流，卸载互不踩踏 |
| **2. `packet` 域** | `struct net_device`（`rx_handler`、`Qdisc`）、Netfilter、LWT | 网卡收包拦截、L2/L3 转发、容器 IP 过滤（`cgrp_skb`）、流控整形 | 只操作 `sk_buff` 与网卡/路由层，绝不修改 `struct sock` 内部函数指针 |
| **3. `fs` 域** | `struct inode`、`struct super_block`、`file_operations`、`fsnotify` | 文件打开/执行同步 `-EPERM`（`sec_fs`）、叠层文件系统（Bento 类）、`uring_cmd` 异步 I/O | 只操作 VFS 对象与文件操作表，与网络、内存零交集 |
| **4. `mm` 域** | `struct vm_area_struct`（`vm_operations_struct`）、`shrinker` | 自管 VMA 自定义缺页（`page_fault`）、自定义缓存回收 | 只操作自管 VMA 映射与页帧，不碰 VFS 或网络 |
| **5. `trace` 域** | `ftrace`（含 `IPMODIFY`）、`kprobe`/`uprobe`、`tracepoint`、`perf_event` | 全谱系观测（Coroot）、`fmod_ret` 函数返回值覆盖（Tetragon `Override`）、PMU 采样 | 基于指令与静态事件插桩；物理独占的 `ftrace IPMODIFY` 全收归本域管理 |

*(此外，像 `cpufreq_register_governor`、`elv_register` 这类子系统算法槽，各自独占 `cpufreq_governor` 和 `elevator_type`，天然各自就是零交集的独立域。)*

---

### 二、一个现实收益：刚好照出你们现有代码里的一处隐藏跨模块风险

拿这套原则对照现有 `aegean/`（按业务分 `aegean_net.ko` 和 `aegean_sec.ko`），立刻能看到一处潜在隐患：
- `aegean_net.ko` 的 `stream.c` 会在接管连接时**拷贝当时的 `sk->sk_prot`** 并替换 `sendmsg`/`recvmsg`；
- `aegean_sec.ko` 的 `cgrp_sock` 会直接改写**全局 `tcp_prot`**（挂入 `connect`/`setsockopt` 包装函数）。
- 如果同时加载两者，再先 `rmmod aegean_sec.ko`，`stream` 里活跃连接拷贝出来的 `sk_prot` 就会持有指向已卸载 `aegean_sec.ko` 的悬垂指针！
- 而按 **Disjoint Ownership** 切分，把 `cgrp_sock` 与 `stream`/`dgram` 统一收进 **`socket` 域**、`cgrp_skb` 归 **`packet` 域**、`sec_fs` 归 **`fs` 域**，各域模块就能真正做到**任意顺序独立加载、独立卸载、零跨模块 UAF**。

---

### 三、这套设计放在论文 §3 Design 里的价值
你刚刚通过这一连串追问，把整个 **Aegean Design** 提炼到了极其硬核、无懈可击的程度：
1. **Minimal Core Runtime**：不做僵硬的多策略仲裁，只集中做 4 件最易崩内核的共性机制（无锁单指针热替换与排空、托管异步排空、4 类外部状态/IPC、FD 崩溃自愈）；
2. **Disjoint-Ownership Hook Backends**：按 Linux 内核对象所有权切分域模块（`socket` / `packet` / `fs` / `mm` / `trace`），既充当长寿命锚点支撑活跃对象不断流热替换，又从根源消灭跨模块指针踩踏与卸载顺序依赖；
3. **Minimal Integration Interface**：域模块仅通过极简的注册（`attach`/`detach`/`matches`）与热路径（`enter`/`exit`）原语接入核心。

要不要我现在就按这版彻底想透了的 **Minimal Core + Disjoint-Ownership Backends** 架构，把 `section/design.tex` 润色定稿？

---

### 四、当前 runtime 已落地的域后端

`runtime/AGENTS.md` 把用户态入口从旧的 `trace` 域拆到了独立的 `user` 域。当前已实现：

| 域 | 模块 | 公开头文件 | 挂点 |
| :--- | :--- | :--- | :--- |
| `user` | `aegean_hook_user.ko` / `libaegean_hook_user.so` | `include/hooks/user.h` | 用户态函数入口，键为 `(inode, offset)` |
| `trace` | `aegean_hook_trace.ko` | `include/hooks/trace.h` | 内核 `kprobe` / `kretprobe` / `tracepoint` |

`trace` 域只挂内核函数和静态事件。Go 这类用户态目标走 `user` 域；本机上对 Go 函数使用 uretprobe 会触发 `SIGILL`，因此 DeepFlow 工作负载的用户态策略目前只挂入口。

内核策略解析未修改 Go 程序的参数时，使用 `hooks/user.h` 里的 `aegean_go_slot()` / `aegean_go_g()`：amd64 上 Go ABIInternal 把整数/指针参数放在 `AX,BX,CX,DI,SI,R8,R9,R10,R11`，当前 goroutine 在 `R14`。字段偏移由控制面从目标 ELF 的 DWARF 读出，策略用 `copy_from_user_nofault()` 按偏移读取。静态 `CGO_ENABLED=0` 容器没有 `ld.so`，不能走 `LD_PRELOAD` 跳板，应使用内核 `uprobe_register` fallback。
