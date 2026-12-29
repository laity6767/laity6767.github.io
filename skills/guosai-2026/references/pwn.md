# Pwn：栈/堆/格式串、协议、竞争与虚拟化

> 参考卡，不是流程：按题目证据取舍，可跳读，也可只取其中一段。

配合 `ctf-pwn` 使用。先确认漏洞和原语，再写完整利用；不要先背模板。内核/虚拟化题见本文第 5 节。

## 1. 20 分钟内的侦察顺序

1. `ctfkit.py bininfo <bin>` + `file`/`checksec`：直接拿 PIE/Canary/NX/RELRO/FORTIFY、**ELF `interpreter` (`PT_INTERP`)、`rpath_runpath`、`glibc_version_hint` 与 `pwn_dangerous_imports`（含 `io_uring_setup`/`prctl`/`seccomp`）**；架构、静态/动态、libc（若给了就解出版本；若没给要泄漏）。看 `ldd`/动态加载器，不能假定远程 libc 与本地相同。
2. 运行一次，画清输入协议：先读长度还是读到换行？是否有菜单、重复循环、fork、线程、超时？把正常交互封装成最小脚本，超时明确设置。
3. 定位 bug 类型与首个原语：溢出覆盖到哪、能否读、能否写、能否控制回调/指针、堆对象布局如何。优先找已经存在的**泄漏源清单**：打印/越界读/格式化/未初始化/报错/分配器指纹/时间侧信道。
4. 写出利用链的最小断言：`primitive → leak → control → shell/ORW → flag`。每步先本地验证，再只换 remote 参数。

## 2. 栈溢出、格式化漏洞与基础原语

- 栈溢出：cycle/De Bruijn 算到返回地址偏移；先找 ret2win/已有后门，再 ret2libc/ROP。Canary：有读泄漏先读；fork server 的字节爆破要确认子进程继承同一个 canary 且失败不终止父进程。PIE 先找 code/binary base 泄漏；NX off 看 shellcode 限制（坏字符/编码）。
- `ret2dlresolve`、`SROP`、栈迁移（leave; ret）、`environ` 泄漏、栈地址固定/ASLR off 都是分支而非默认路线；先证明缓解实际开启与否（`checksec` 输出保存）。
- 格式串：参数化发送（`%p.%p...`/位置索引），找输入缓冲区在栈/寄存器中的偏移；`%n` 写计数、`%hn` 分段、长度修饰符对齐目标宽度。先读 GOT/栈/返回地址，再决定写哪；AFTER 写前保存原始值，变化不对查 `%n` 写到的是否真是目标地址。
- 整数与边界：有符号/无符号转换、`strlen` 与读长度不一致、负数 size、截断后比较、off-by-one null byte、API 参数写反（如 `snprintf` 格式串与长度参数颠倒导致的越界溢出）。逐个输入边界点（0、1、max、max+1、-1）看分支，不只发一个 payload。

## 3. 堆利用（按 libc/分配器版本）

1. 先判版本、分配大小落哪个 bin、是否有 tcache/fastbin/safe-linking/指针保护。glibc 2.26+ tcache；2.32+ safe-linking；2.34+ 去 fd 符号/更多校验；不要拿旧版的 `__free_hook` 思路硬套新库。
2. 操作原语：分配/释放/编辑/显示菜单常见；找 UAF、double free、overlap、out-of-bounds 改 size/fd/next、越界读。用 gdb malloc 视图/`heap` 插件或旧版 `pwndbg`/`gef`（若可用）确认实际 chunk 地址与大小。
3. 泄漏：unsorted bin 的 `main_arena` 指针、tcache fd、堆上残留地址、`environ`、libc GOT、unsorted chunk 重叠；先读再写。Safe-linking 编码解 `chunk_addr>>12` 异或。
4. 写原语：tcache poisoning（考虑 count/key 校验）、fastbin dup、unsorted bin attack（现代版本受检）、large bin attack、House of Force/Botcake/Orange 等都有前提；从你实际拥有的 UAF/编辑能力推导，不靠名字猜。FSOP/exit handler 需知道 libc 版本字段。
5. **glibc 2.34+ 通用收口（House of Apple 2 / House of Cat / `io_uring`）**：
   - **House of Apple 2**：无 `__free_hook` 后借 large bin attack 劫持 `_IO_list_all` 或 `stderr`，构造伪造 `_IO_FILE_plus` 与 `_wide_data`（使 `_mode > 0`、`_IO_write_ptr > _IO_write_base`、`_wide_data->_IO_write_base = 0`、`_wide_data->_IO_buf_base = 0`、vtable 指向 `_IO_wfile_jumps`），在 `exit`/刷新时进 `_IO_wfile_overflow` 劫持执行流（配合 `setcontext` 或 `system`）。
   - **`io_uring` 绕过严格 seccomp**：沙箱禁 `open`/`read`/`write` 但放行 `io_uring_setup`/`io_uring_enter`/`io_uring_register` 时，手写汇编映射 SQ/CQ 环形队列，提交 `IORING_OP_OPENAT`/`READV`/`WRITEV` 读 flag。
   - **自定义 VM 逃逸**：若目标为自研字节码虚拟机（如 `TinyVM`），检查寄存器/虚拟内存的负索引或有符号越界读写，读写宿主解释器栈/BSS 劫持控制流。

## 4. 协议解析与条件竞争

### 协议/解析器

- 把协议画成状态机：握手/包头大类/长度/偏移/校验/分片/压缩/结束符。对比文档与实现；常见漏洞是长度与真实剩余不一致、嵌套长度、负数/回绕、TLV 类型混用、复制到固定栈/堆缓冲区。
- 先做差分与边界表：空负载、最大长度、长度字段大于实际、嵌套空层、重复字段；记录服务端回包/断开/崩溃。崩溃是原语线索，但不同环境可能不存在同一崩溃。
- Pwn 协议题常常需要长会话与精确分帧：`recvuntil/recvall`、超时、粘包处理先稳定；别把网络时序 bug 当解析漏洞。若题目给模拟器/硬件协议，先在本地仿真器验证。

### 条件竞争（race）

- 找共享状态/文件/数据库/TOCTOU/多线程锁粒度；确定“检查”和“使用”之间能插入什么。常见题型：余额/配额、文件替换、锁释放、信号处理、double fetch。
- 扩大窗口：多线程/多进程、CPU 亲和（如用 `sched_setaffinity` 把攻击线程绑到同核增加交织概率）、用 C 语言极速客户端或并发连接，循环重试；记录第几次成功/成功率与失败分布。可靠利用或至少重复命中，不算“偶发报错”。
- 如果线程共享堆，竞争常与 UAF 连用：一个线程释放/改对象，另一个仍使用或分配重叠；用 sanitizer/调试版找，但远程只靠行为验证。

## 5. 内核与虚拟化逃逸

### 内核

- 侦察五连：`uname -a`、`/proc/kallsyms` 是否可读/`kptr_restrict`、`dmesg_restrict`、SMEP/SMAP/KPTI、配置与 CPU 漏洞文件；题目常给自定义驱动或 ioctl，不一定是 CVE。
- 驱动题读 `copy_from_user`/`copy_to_user`、ioctl 命令号、越界读写、UAF、引用计数/锁、`userfaultfd`/`msg_msg`/`pipe_buffer`/`seq_operations` 等 spray。先拿任意读或写/受控调用，再决定提权方式。
- 内核 KASLR 需泄漏；静态内核可用符号/`vmlinux` 偏移，远程若不同 build 先验偏移。提权原语如 `modprobe_path`、`core_pattern`、覆盖 cred、`commit_creds(prepare_kernel_cred(0))`，受限于 SMEP/SMAP/KPTI 时用 ROP/JOP。
- 卡住先分辨：连不上/实例坏死（换实例，不改 exploit）、偏移/时序/堆布局、payload 被 NUL/长度截断、远端 libc/内核版本不同。记录每类实验的地址/偏移/返回码。

### 虚拟化逃逸

- QEMU/KVM/VMware/Hyper-V 简单题常是自定义设备或代码题：读设备 MMIO/PIO 处理函数、队列描述符、长度/索引校验、DMA 地址/权限、竞态。先找 guest 如何触发、device 如何读写 host 内存。
- 从 guest 枚举 PCI/设备寄存器，保存正常访问序列；构造越界/非法状态要能复现崩溃或读回数据。不要默认“打的是某公开 CVE”；有产品版本才走 CVE 路线。
- 逃逸通常需要 guest 内代码或已给 guest 程序；先完成 guest 到 device 的调用证明，再升级到 host 文件读取/shell。每次实验保留快照，避免把宿主/靶机状态弄丢。

## 6. 写利用与收口

- 本地先通过：`checksec` 结果、偏移、泄漏值、每个断点的实际内存；再改远程 host/port。远程失败时按地址/时序/堆布局/数据/环境五分叉做一条诊断实验，不盲改 256 次。
- 地址/输出随机时先重复打两次验证 ASLR 是否开启；有固定 fork/无 PIE 就用确定偏移，勿无意义爆破。
- 已有 arbitrary read/write/controlled call/shell 时，用 pwntools 写最小收口模板并核对实际版本/保护；模板不替代对原语的验证。
- 候选 flag 从远程实际回传/stdout/文件读取并保留原始字节；本地验证只到 `VERIFIED`，平台接受与分数变化才 `ACCEPTED`。

## 7. 近期案例增补（2025–2026）

- **QEMU 自定义 PCI 设备 UAF → 宿主逃逸**（强网杯 2026 `ez_qemu`）：每连接起一个 QEMU（TCG），guest 是 root shell，目标是在宿主 QEMU 进程执行命令读宿主文件。套路：`mmap` BAR `resource0` + 配置空间 `command |= 7`（MMIO + bus master）→ `/proc/self/pagemap` 取 guest 物理地址（页面 `mlock`）→ 某设备越界读泄露 QEMU PIE（如 logger `off=0x1010` 使 `0x1000-off` 下溢）→ 算 `system@plt`；NIC RX 描述符的 `a0/a1/st` 可向任意 guest 物理地址做 DMA，落在 BAR 区间就成了跨设备 MMIO 写；0x60 大小类对象（watchdog 定时器 vs audio buffer）做 UAF：填满 tcache(7) → fastbin → `calloc` 复用 → commit 覆盖 `+0x08` 命令串和 `+0x48` 回调 → RX 收尾调用缓存的旧指针 `call(obj+8)` → `system(cmd)`。
- 细节坑：glibc 2.35 的 `calloc` 不走 tcache；跨线程 arena 不能复用（先在 vCPU 线程重新 alloc）；必须在**同一次 RX 回调内**完成 释放→复用→覆盖→调用（否则旧 QEMU timer 到期先炸）；guest 无 libc → 编译静态 freestanding ELF，经串口 base64+gzip（`uudecode`）上传；结束 `poweroff -f` 释放实例。
- **glibc 2.32+ safe-linking 与 House of Apple 2**：tcache fd 是 `ptr ^ (chunk>>12)`；新版本 `__free_hook`/`__malloc_hook` 不可用，主力走 **House of Apple 2 / House of Cat**（large bin attack + `_IO_wfile_overflow`）、exit_funcs、`setcontext` 或 **`io_uring` seccomp 绕过**。
- **V8/JS 引擎题**（如 `Babyv8`）：先定位版本 → 看是否开了指针压缩/沙箱 → 常见 `ArrayBuffer` OOB/`wasm` RWX 或 JIT → 再提权读 flag；不要按旧版偏移硬套。
- **CISCN/长城杯与 VM Pwn**：留心 `snprintf` 参数写反（如 `minihttpd`/`anote`）、自定义 VM 负索引越界（如 `TinyVM`）。
- **内核题**：先 `uname`、`/proc/kallsyms`、`kptr_restrict`、SMEP/SMAP/KPTI；自定义驱动先读 `ioctl`/`copy_from_user`；用 `modprobe_path`/`core_pattern`/`cred` 提权或 `commit_creds(prepare_kernel_cred(0))`。
- 竞态：`userfaultfd`、多线程窗口、双取、`sched_setaffinity` 绑同核；先复现成功率再谈利用。
- **离线 Pwn 深度手册与 ELF 分析器**：V8/Kernel/Heap/ROP/Arbitrary-Write 专项 playbook 可查 `ctfkit.py kb search "<主题>" --source qq_skills`（如 `browser-exploitation-v8`、`kernel-exploitation`、`heap-exploitation`）；ELF 熵与节区快速体检亦可辅助调用 `<DSH_HOME>/offline-corpus\tools\elf_analyzer.py`。
- **glibc 2.39–2.41 现代堆缓解与选路表（v2026.20.0）**：

| 版本变化 / 机制 | 影响与约束 | 主流分析与选路方向 |
|---|---|---|
| `Safe-Linking`（2.32+ 持续强化） | tcache / fastbin 单链表指针与 `chunk >> 12` 异或混淆 | 须先取得堆地址泄露才能准确推算指针关系 |
| `global_max_fast` 收紧（2.39+） | 传统 unsorted bin 扩大 `global_max_fast` 路径受限/易崩 | 避免硬套老版 fastbin 扩展模板，转向规范化的堆重叠或 FSOP |
| 无 `__malloc_hook` / `__free_hook`（2.34+） | 直接覆写 hook 失效 | 关注 `_IO_FILE_plus` / `_wide_data`（**House of Apple 2**、`_IO_wfile_overflow`、`_IO_str_jumps`）、`exit_funcs` 或栈迁移 |
| 无显式 `free()` 约束 | 难以直接构造常规 UAF / Double Free | 评估 top chunk（wilderness）与 `sysmalloc` 路径（**House of Tangerine**，2.39+ `how2heap`） |
| `io_uring`（内核与沙箱题） | 共享 SQ/CQ 环形缓冲区与引用计数/竞态面；支持 `IORING_SETUP_NO_MMAP` / `IORING_SETUP_NOSQARRAY` | `bininfo` 自动提示 `io_uring`；结合 seccomp 规则审阅异步 ring 初始化与系统调用边界 |
| Protobuf-c 自定义协议服务 | 结构体字段混淆、变长解析与整数/长度边界问题 | 先用 `ctfkit.py protobuf <bin_or_hex>`（MCP `protobuf_decode`）无 `.proto` 还原字段线类型与 `schema_guess` |
| 本地与远端 glibc 小版本差异 | 本地成功、远端在偏移调用处断连 | 先用 `bininfo` 查看 `gnu_build_id`；遇到远端行为不符时，先核验远端实际 Build-ID / 版本串（如 `2.35-0ubuntu3.8` vs `3.19`）与函数/gadget 偏移 |
| seccomp BPF 过滤器异常 | 静态看到 `prctl(PR_SET_SECCOMP)` 但规则疑似未生效 | 用 `strace` 核验实际返回值；classic BPF 若出现越界跳转（`jt/jf >= flen`），内核 `bpf_check_classic()` 会以 `EINVAL` 拒绝安装 |

- 更多细节见 `references/recent-trends-2026.md` 第 3、9、10 节。
