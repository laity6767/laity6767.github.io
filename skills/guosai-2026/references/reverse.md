# 逆向工程：从行为 oracle 到自解密、VM 与多进程

> 参考卡，不是流程：按题目证据取舍，可跳读，也可只取其中一段。

配合 `ctf-reverse` 使用。先回答“程序怎样判定成功”，再决定静态还是动态；不要一上来全量反编译或暴力。

## 1. 侦察顺序

1. **身份与输入面**：文件 magic、架构、位数、导入表、节区、是否 .NET/JAR/APK/Python/WASM/固件；运行一次无参/帮助/错误输入，记录 usage、退出码、输出、是否等 stdin/网络/文件。`file/readelf/objdump/rabin2`（Windows 有 `strings/objdump/readelf`，无 `file` 时用 `ctfkit.py triage` 或在 WSL 用 `file`；r2 在 WSL Kali）。
2. **保护与壳**：PE 查 packer、节区熵、UPX 标记、TLS 回调、导入是否异常少；ELF 查 stripped、PIE、`init_array`、反调试符号。先确认是否硬件断点/内存转储能直接看到解密后的代码。
3. **定位验证器**：搜索正确/错误提示 xref，追踪输入缓冲区到比较/校验/加密调用；没有明文字符串时从读取输入的系统调用/API 反向追。
4. **建立 oracle**：能运行就构造已知输入，观察输出/退出码/耗时/文件/网络。**程序自己说不认，比“猜测明文”可靠**；保留诱饵 flag 的意识——静态看起来像 flag 的常量、未引用字符串、调试符号都不算已验证候选。

## 2. 静态与动态配合

- 静态：`ctfkit.py bininfo` 速扫保护、**22 项加密常量**、`runtime_hints`（UPX/Go/Rust/.NET/Nuitka/WASM/PyInstaller）、**`antidebug_hints`** 与自定义 Base64 表 → `ctfkit.py decompile --out-dir ...` 无头 IDA Pro 9.2 Hex-Rays F5 导出 C 伪代码、**`segments`（含 `rwx` 权限）与 `imports`**；配合 `objdump -d`/`r2 -A`；`.NET` 用 **`dnSpy.Console.exe`**（无头反编译）或 `dnfile`、Java 用 `jadx`/`cfr-0.152.jar`、Python 用 `dis`/`uncompyle6`/pycdc。
- 动态：本地 Linux 二进制用 WSL `gdb`（GEF + `/opt/pwndbg`）、`gdb-multiarch`、`qemu-system-x86_64`、`qemu-x86_64`/`qemu-arm`（`qemu-user` 已装）、`strace`/`ltrace`，Windows 用 MinGW `gdb`；在输入读取后、比较前、成功分支前下断点，dump 寄存器和内存。
- 反汇编与源码相似不代表等价：注意编译器优化、调用约定、无符号/有符号除模、SIMD、内联与尾调用。符号名/字符串可伪造，以实际执行路径和约束为准。

## 3. 反调试、混淆与自解密

| 现象 | 可测信号 | 处理 |
|---|---|---|
| ptrace/调试器检测 | `PTRACE_TRACEME`、`TracerPid`、调试端口、`IsDebuggerPresent`、窗口/进程名 | 静态 Patch 分支/返回值，或写 `LD_PRELOAD` 伪造 `ptrace` 返回 0，或在 GDB 改写 `/proc/self/status` 的 `TracerPid`；不要从头“绕过一切” |
| 时间/异常反调试 | `rdtsc`、`GetTickCount`、`SIGTRAP`/VEH 异常流、`int 3` | 记录时间基准与异常处理器；改时钟/单步时处理异常，必要时用模拟器/Unicorn 跑片段 |
| 加壳/压缩 | 入口在非常规节、导入少、高熵、运行后才展开代码 | WSL 已装 `upx`（`upx -d`）；通用/自解密壳在 OEP/内存写执行后下断点，用 GDB `dump binary memory` 导出内存段送 IDA 修复；能动态 dump 就不手写 unpacker |
| 自修改/自解密 | 循环写代码段、异或/加/减/RC4 密钥流、运行时生成字符串 | 找写入目标区、密钥来源、轮数；在 `mprotect`/解密循环后下断点 dump 明文代码/数据；也可抽出算法用 Python/Unicorn 模拟 |
| 控制流平坦化/MBA | 大 dispatcher switch、状态变量、MBA 恒等式 `x+y=(x^y)+2*(x&y)` | OLLVM 平坦化用 `deflat`（angr）或动态块执行 trace 恢复 CFG；MBA 直接用 Z3 `BitVec` 符号化简与求解 |
| 花指令/伪壳特征 | 伪 VMP/Themida 外壳、反汇编错位、`jz+1`/`jz+2`/`jge+6` 永真假跳转 | 从真实跳转目标对齐；写 IDAPython 脚本批量 `nop` 花指令并重建函数；动态 trace 校准 |

补丁只写在工作副本，保留原文件 SHA-256。若修改后结果变了，再用原始程序/独立脚本验证候选，而非把补丁行为当题目本意。

## 4. 自定义虚拟机保护（VM）

目标不是“逆完整个 VM”，而是恢复对 flag/输入的约束。

1. **识别结构**：找一个取指-译码-执行的 dispatcher；定位 bytecode 指针/PC、virtual SP、寄存器/栈数组、handler 表（常见为地址表或 switch）。用动态 trace 找每个 handler 的入口和 `PC` 增量。
2. **抽 bytecode**：从内存 dump 加密/解密后的字节码与常量池；确认 VM 指令宽度、立即数端序、每条指令是否变长。
3. **逐 opcode 定语义**：对每个 handler 给少量测试输入/用符号执行，观察输出栈/寄存器；登记 `ADD/SUB/XOR/ROL/CMP/JMP/READ` 等。先只做执行路径经过的 opcode，不必全部。
4. **Lift 或重写**：把字节码转成 Python/伪代码；若 VM 只是校验输入，直接把约束交给 z3，或做逆操作（例如每字节独立置换/查表）。动态 trace 可用来校验你的 VM 模拟器每条指令状态一致。
5. **避免暴力**：若输入空间远大于指令数，暴力无意义；先用结构/自校验（magic、CRC、比较点）切成小块，必要时逐字节/逐块验证。

## 5. 多进程协同程序

此题难点是 IPC 与状态共享，不是单进程算法。

1. 列进程/线程与父子关系；找管道、Unix socket、TCP/UDP、共享内存、信号量、锁文件、环境变量或 `PTRACE_PEEKTEXT`/`PTRACE_POKETEXT` 分段解密。Linux 用 WSL `strace -f` / `ltrace` / GDB `set follow-fork-mode`（或 `LD_PRELOAD` 拦截），Windows 用调试器跟随。
2. 给每条 IPC 消息加编号，记录发送者→接收者、原始字节、阻塞/等待关系；画出谁先读谁先写。若子进程被父进程 ptrace/调试，识别真实校验发生在哪个进程。
3. 找可独立喂输入的端点：能否直接启动 worker 绕过父进程？父进程只做编码/拼接/解密而 worker 做比较？把各进程输出组合后是否得到完整 flag/密钥？
4. 选择性 hook：在通信读写或比较前下断点，保存中间值；必要时用 FIFO/本地代理重放消息，而非改整个程序。注意时序/竞争，重复运行统计稳定性。
5. 最终写一个从原始输入到 flag 的独立脚本/流程，证明不依赖调试器偶然留下的状态。

## 6. 密码算法识别与逆向

- 先用常量/结构指纹：AES S-box/RCON/T-table、TEA `0x9E3779B9`、RC4 256 字节初始化、MD5/SHA 初始常量、RSA 大整数、Base64 字母表、XXTEA、ChaCha 常量。`findcrypt`/Ghidra 插件/符号名只能给候选，最后靠动态输入输出或小向量验证。
- 记录：分组长度、轮数、密钥/IV 从哪来、模式、填充、字节序、明文/密文是 raw 还是 hex 编码。白盒 AES/T-box 题把查表当已知映射，能调用程序就用 chosen-plaintext oracle，必要时 DCA/DFA/代数分析。
- 如果算法输出不对：优先对拍标准测试向量、检查 ROL/ROR 方向、signed/unsigned、字节顺序与最后一轮是否少 MixColumns，不要把实现 bug 当密码难题。
- 跑得动就做 chosen-input 差分：两次只差一字节，看哪些输出字节改变，能快速区分置换、XOR 流、分组扩散、哈希。

## 7. 收口清单

- 候选来自原始程序的成功判定或等价的独立重构；静态常量只作为待验证假设。
- **多解与唯一性核验**：遇到状态机/FSM/多阶段授权校验产生多个满足输入或大规模候选集时，核查全部分支、长度/字符集/附加校验和动态输出缓冲区，确认唯一解与精确字节（`ctfkit.py flag`）后再提交，避免盲目猜测大小写或标点变体。
- 保存：原始文件 hash、输入字节、stdout/退出码/断点处内存、还原脚本或补丁说明。反编译大工程只保留关键函数/地址与结论。
- 同一保护层连试两种通用脱壳/反调试路径都无新代码/新输出，换到行为 oracle 或算法还原；同一算法错误两次先对拍向量和字节序。

## 8. 近期案例增补（2025–2026）

- **加载期壳（强网杯 2026 `ELFStudy`）**：校验函数藏在 LOAD 段尾页 slack（`filesz` 超出段仍被按页映射）。`TEXTREL + BIND_NOW`、`RELASZ` 比实际少、`.rela.dyn` 指向 dynsym 内部、空白区紧邻高熵区，都是信号。借 `R_X86_64_COPY` 改 dynsym、把符号改成 `STT_GNU_IFUNC` 让 `ld.so` 在重定位阶段调用 resolver stub；stub 链式 XOR 解密（高地址→低地址，key 累加）、写 `call` 跳转到解密函数后 `rep stosb` 自毁，并用副本还原 `.rela.plt`。静态 `objdump` 看不到 → 看程序头对齐/页 slack/`readelf -r`，或用 `setarch -R` + `ptrace` 在 `_start` 前 dump `/proc/pid/mem`。
- 壳里的反调试：`r_debug->r_brk` 首字节 == `0xcc` 不解密、`/proc/self/status` 的 `TracerPid` 必须 0、`link_map` 数量 >7 退出。
- 解密后的校验常是 **Feistel/ARX**（`rol/ror` + 黄金比例常数）：轮函数可逆，逆轮序直接倒推；注意常量在解密 blob 内。
- 非常见架构：C-SKY / M-CORE（`ezCsky` 车机固件，用 IDA 对应处理器插件或 Ghidra 分析带符号的 `rc4`/`swap`/`xor` 与递推异或）、MIPS、RISC-V、固件；Ghidra/IDA 需对应处理器支持。默认先看字符串 + RC4/S-box 指纹，再看交叉引用。
- 伪 VMP 与极简 VM：如 `vt`（`.text` 永真/永假花指令 IDAPython 去花）、corCTF 2025 `bubble-vm`（双指针带状内存 VM，提取 bytecode 写模拟器 + Z3）。
- **离线 JS / 逆向语料与 Unity 工具**：前端 JSVMP、瑞数、AST 去混淆、WASM/WebWorker/Webpack 桥接直接查 `ctfkit.py kb search "jsvmp" --source offline_packs`（含 `hello-js-reverse` 与 `jsr-reverse` 的 `sandbox-runner.js`/`hook-generator.js`）；中文逆向专题（122 份 `rev-skills-pack`）查 `ctfkit.py kb search "<关键词>" --domain reverse-engineering`；Unity 资源提取可直接调 ARTEX 便携 `UnityPy.exe`（路径见 `ctfkit.py arsenal --category reverse`）。
- **反 AI/LLM 逆向陷阱识别与绕过（BLA 类 2026 防护）**：
  - *诱饵与词法诱导*：VLQ v3 假 SourceMap、`$00_AAA_enclave_` 等字典序置顶诱饵符号、假 SGX/TEE 清单、伪造崩溃栈（`SIGSEGV_ENCLAVE_...`）——一律以**真实运行时交叉引用和行为 oracle**为准，不按名字/排序先信。
  - *预算耗尽陷阱*：数论永真/永假不透明谓词（如 $7x^2 - 1 \not\equiv y^2 \pmod 7$）、Tarjan SCC 调用图迷宫、Electron `>32` 诱饵 fuse 哨兵、SQLite `GENERATED ALWAYS AS (...) VIRTUAL` 陷阱列——用 Z3 快速化简或只解析真实执行分支，避免全量静态展开。
  - *运行期“楚门世界”与交叉自校验*：CDP/V8 Inspector/Frida/WebDriver 检测返回伪造遥测；跨制品 `self-seal` SHA-256 校验（JS↔WASM↔native sidecar）防单独剥离——先比对带/不带调试器的 syscall/输出差分，再在干净环境验证最终候选。
- 更多细节见 `references/recent-trends-2026.md` 第 5、9 节。

## 9. 2025–2026 非传统目标与保护层速查表（v2026.20.0）

| 目标形态 | `bininfo` 识别特征 | 首选分析/工具路线 |
|---|---|---|
| **Godot 游戏包** | `GDPC`（`.pck` / 内嵌资源） | 用 `gdsdecomp` 解包 `.gdc`/`.gd`/`.tscn`，审查状态变量与资源加载逻辑 |
| **WebAssembly (WASM)** | `\x00asm\x01\x00\x00\x00` | `wasm2wat` / `Binaryen` 或 IDA/Ghidra WASM loader；复杂算术用 `wasmtime` / `wasmer` 脚本驱动验证 |
| **Go / Rust 剥离二进制** | `Go build ID:`、`runtime.main`、`rustc/` | Go 用符号恢复脚本重建类型/函数表；Rust 关注 `_ZN...` 修饰名、枚举布局与 async 状态机 |
| **OLLVM + MBA 混合算术** | 超大 switch 分发循环 + 冗余位运算 | 控制流平坦化用 `angr` / Triton / IDAPython 去平坦；MBA 表达式用 `SymPy` 或 Z3 等价化简 |
| **Nuitka / PyArmor / Cython** | `__nuitka_binary_dir`、`__pyarmor__`、`__pyx_` | Nuitka 聚焦 Python C-API 帧与常量；PyArmor 结合 `Frida` 运行期观察；Cython 直接反编译 `.pyd`/`.so` 函数表 |
| **eBPF 字节码** | `bpf_prog_load`、`.BTF` | `llvm-objdump` 反汇编受限指令集，梳理 map 键值结构及内核/用户态数据通道 |
| **Protobuf 无 schema 协议** | `protobuf_c_message`、规则 varint tag | 先跑 `ctfkit.py protobuf <file_or_hex>`（MCP `protobuf_decode`）还原字段树与 `schema_guess` |
| **Flutter / Dart AOT** | `_kDartVmSnapshotData`、`libflutter.so` | 定位 snapshot 与 `libapp.so` 字符串/符号表，配合动态 hook 核对关键接口 |
| **Windows PE VEH 异常流** | `AddVectoredExceptionHandler`、故意除零 `0xC0000094` | 审查异常处理函数对 `CONTEXT.Eip`（32 位偏移 `0xB8`）的增减与调试器分支差异，从实际落地字节重新反汇编（防重叠指令错位）；配合自定义 Base64 表验证 |
| **Go `.gopclntab` 与反调试扰动** | `bininfo` 报 `go_pclntab`、`TracerPid` | 即使 `-s -w` 剥离符号仍可借助 `.gopclntab` / GoReSym 恢复 `main.*` 函数；关注 `TracerPid` 等检测结果是否静默扰动密钥字节（如取反首字节），并留意小端立即数重叠栈写 |
| **自定义节区隐藏数据** | `bininfo` `custom_sections` 非空（如 `.secret`） | 核对文件偏移、长度与熵值，结合已知 flag 前缀做快速单字节/循环 XOR 或 TEA/RC4（核验 `0x9E3779B9`、`KSA/PRGA`）验证 |


## 移动安全路由（`ctf-mobile`）

- 遇到 `.apk` / `.dex` / `.smali` / `.ipa` / Flutter / React Native / Unity IL2CPP 题目时，优先加载专用技能 **`ctf-mobile`**（搭配 `android-pentesting-tricks` 与 `ctf-reverse`）：
  1. 先 `ctfkit.py unpack <apk> --out ctf-work/<cid>/apk_unpacked` 拆包查看 `AndroidManifest.xml` 与 `lib/*/*.so`；
  2. Java/Kotlin 层用 `jadx`（大 APK 可卸载远程节点）与 `apktool` 搜关键字及 `exported="true"` 组件；
  3. Native `.so` 走 `ctfkit.py bininfo` + `decompile`（IDA 9.2 F5），重点定位 `Java_*` 与 `JNI_OnLoad` → `RegisterNatives`；
  4. 动态校验/加壳/SSL Pinning 用 Frida hook 或内存 dump DEX（详见 `ctf-mobile` 技能卡）。
