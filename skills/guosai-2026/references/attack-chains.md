# 攻击链路速查（入口信号 → 判别 → 原语 → flag）

> 参考卡，不是流程：按题目证据取舍，可跳读，也可只取其中一段。

> 用法：拿到题 → 用第 6 节表定位 1–2 条候选链路 → 从第 1 步开始做**最小判别实验** → 命中就收口，证伪就换链。
> 每条链路都要回到「原样候选 + 独立复现 + 平台回执」三件事。工具用法见 `references/toolchain.md`。

## 0. 通用骨架（所有题都先走这 5 步）

1. **读规则 + 题面 + 附件**：题型、入口（本地文件 / URL / ip:port / 模型）、约束、flag 格式。
2. `ctfkit.py triage <附件> --deep`：真实格式、SHA-256、熵、嵌入签名、尾部数据 → 定主域。
3. **写一条可证伪假设**：预期命中信号 + 证伪信号 + 成本最低的判别实验。
4. **拿原语**：读、写、执行、泄漏、oracle、控制流之一；没有原语就别谈“利用”。
5. **收口**：候选原样字节 → 独立复现 → 平台回执（`CANDIDATE→VERIFIED→ACCEPTED`）。

### 0.1 停滞破局协议（Divergent Metacog + Tier-1 突破优先 + 负向情报）

- **Tier-1 突破优先**：一旦出现具体利用原语或高价值线索（actuator/redis/SQLi/上传/源码泄露/凭证），**立刻停止派发宽泛侦察**，集中火力做最小 PoC 验证与收口（`T1 突破 > T2 确认 > T3 扩面`）。
- **负向情报落盘**：已证伪路径用 `ctfkit.py case rule-out` 登记（避免后续专家重复踩坑）；查 `poc` 时同步留意 `polarity=negative` 条目。
- **反事件触发停滞破局**：当 `case handoff` 返回 `stall_detected: true`（0 条 `confirmed` 且 ≥3 条 `ruled_out` 或 ≥3 条 `potential`），暂停同轴微调，切换发散视角（或派 `metacog-challenger`）跑**五维正交框架**：
  1. **价值逆转**：反转认证、金额、角色、信任方向等隐含假设；
  2. **栈偷懒假设**：按语言/框架推测最易被跳过的校验、默认口令或次要路由；
  3. **正交笛卡尔组合**：把两个低危原语跨层拼接成利用链；
  4. **单点深变异**：锁定单点依次变更参数名、HTTP 动词、编码、载体与时序；
  5. **覆盖率反问**：这段路径是真的“已证安全”，还是只是“尚未测试”？
  - 每条新提案必须写成 **4 要素可执行契约**：`[动词, 具体对象, 产物路径, 命中信号]`。

---

## 1. Web 链路

### 1.1 通用侦察 → 入口判定 → 利用

```
HTTP 正常请求/错误请求各一条
→ 看 Server/框架/Cookie/JS endpoint/源码泄露/robots/git
→ 分 5 类形态：A 自研业务 | B 真实组件 CVE | C bot/XSS | D 代理缓存走私 | E 供应链
→ A: 画路由/角色/状态机 → 找越权/注入/上传/逻辑
→ B: 版本硬证据 → CVE/PoC 裁剪
→ C: bot 可达域/cookie/CSP → XSS/CSRF/缓存
→ D: 缓存键/解析差异 → 投毒/走私/欺骗
→ E: 依赖/构建脚本 → 可控输入到执行
```
工具：`curl -i`、Python `requests`、`arjun`、`wafw00f`、`sqlmap`、`playwright`。

### 1.2 SQLi

```
单引号/布尔/算术差分确认注入存在（对比真/假条件响应差异）
→ 判数据库方言（报错/版本函数/注释）
→ 联合查询列数/类型 → 爆库表列 → 读 flag
→ 无回显：布尔盲注/时间盲注/带外
```
先手工，sqlmap 只做加速：`sqlmap -r req.txt --batch --dbs`。

### 1.3 文件上传 → RCE

```
确认前端/后端校验 → 测扩展名/MIME/魔数/双扩展/大小写/尾随点/截断
→ 确认上传后真实路径与是否可访问
→ 能否被 Web 解析为代码（php/jsp/asp 等）
→ 写 WebShell / 上传配置文件 / 覆盖模板
```

### 1.4 命令执行 / SSTI

```
注入点：参数进模板/命令/代码执行函数
→ 回显探测：算术表达式 → 版本/配置 → 读文件 → 命令执行
→ Twig 无字母数字：|attr、__globals__、select|string|urlencode 拼字符
→ 被 disable_functions 拦：换函数/插件/写入可执行目录
```

### 1.5 认证 / 授权 / 逻辑

```
建 角色×对象×动作 矩阵 → 换 ID/uid/tenant 测越权（以服务端返回数据为准）
JWT：先用 `ctfkit.py jwt <token>` 解 header/payload → alg:none/算法混淆/kid 注入/弱密钥/jku
Session：固定/预测/过期/跨域/反序列化
逻辑：状态机跳步、负数/溢出、优惠券、验证码重放、密码重置 token
```

### 1.6 SSRF：解析差异 → 内网 / 云元数据（vaultlink 链）

```
入口：/api/proxy?url= 只做 scheme + 主机白名单（不管端口、不解析后复核）
→ 试 userinfo 歧义：%5C@127.0.0.1:PORT（校验侧见白名单主机，连接侧连回环）
→ 回显「实际连接 host:port」= SSRF oracle
→ 枚举内网服务（/config、维护口、Redis、relay）
→ 云元数据：阿里云 ECI 用 100.100.100.200；/latest/user-data → base64 -d | gunzip → Pod spec → env 里的 flag
→ 其他云：先确认厂商/平台，再试对应元数据地址/头
```
变体：十进制 IP、IPv6、重定向、DNS rebinding、多 `@`、尾点、大小写、编码。

### 1.7 PHP 源码泄露 → gopher → Redis Session → 反序列化 → 写文件 → WebShell（ezphp 链）

```
源码泄露（php://filter、备份后缀、.git）→ 读过滤/依赖/composer.lock
→ SSRF 协议黑名单漏 gopher:// → gopher 发原始 RESP 打内网 Redis
→ 找 Session 存储：PHPREDIS_SESSION:<sid>；从 Set-Cookie 拿 SID
→ 伪造 Session 值：name|<serialized-gadget>；用 a:2:{i:7;<gadget>i:7;i:7;} 让析构在解码时触发
→ 依赖 POP 链写文件（如 Guzzle FileCookieJar）→ 落点可写+可访问+交给 PHP 解析
→ WebShell 避引号用 chr() 拼参数名 → 读 flag
```
注意：RESP 长度按字节精确；gopher 只解一层 `%xx`；`session.use_strict_mode` 时先让 SID 落地。

### 1.8 LFI / 路径穿越

```
file=? → 试 ../ 与过滤：....// 双写、URL 编码、绝对路径、/proc/self/environ
→ php://filter/convert.base64-encode/resource=index.php 读源码
→ 日志包含/临时文件/上传临时文件 → RCE
```

### 1.9 缓存投毒 / 缓存欺骗 / 请求走私

```
确认缓存键与共享缓存（看 Age/X-Cache/Cache-Control 等）
→ 未键控输入每次只变一个（X-Forwarded-Host、X-Proxy-Path、CORS Vary、参数解析差异）
→ WCD：路径分隔符 ;/%0a + 静态后缀诱使反代缓存私有页再取证
→ 走私：CL/TE 差异、Hop-by-Hop（Connection: Transfer-Encoding / close, X-User 剥离鉴权头）、OPTIONS+Body、H2→H1 降级
```

### 1.10 组件 CVE / 供应链 / 无文件内存马

```
组件版本硬证据 → Next.js CVE-2025-29927（x-middleware-subrequest）/ Traefik / 框架反序列化 PoC 裁剪
供应链：依赖名近似/typo、安装脚本（preinstall/postinstall）、lock 来源、CI token 范围
无文件：写盘被拦 → 内存马（Tomcat/Spring Filter/Interceptor、Express 路由、PHP 内存流、Python ctypes）
```

---

## 2. Pwn 链路

### 2.1 栈溢出（ret2win / ret2libc / ROP / SROP）

```
checksec（PIE/NX/Canary/RELRO）→ 运行探输入协议
→ cyclic 找偏移
→ 有 win 函数直接 ret2win
→ 无：泄漏（puts/printf/栈）→ 算 libc base → one_gadget/system("/bin/sh")/ROP
→ 远程：核对 libc/ld 版本（libc.rip 特征；或给 libc 时 patchelf 本地复现）
```
工具：pwntools `ELF/ROP/cyclic`、`one_gadget`、`ROPgadget`、`patchelf`、gdb+GEF/pwndbg。

### 2.2 格式化字符串

```
确认 %p/%x 回显 → 找输入在栈/寄存器中的偏移
→ 泄漏栈/libc/PIE/Canary（%p 链）
→ 构造 %n/%hn 任意写：GOT/返回地址/exit_funcs
```

### 2.3 堆（tcache / fastbin / UAF / FSOP）

```
确认分配器版本（ldd --version / libc）
→ 菜单原语：alloc/free/edit/show → 找 UAF/overlap/OOB
→ 泄漏：unsorted bin 的 main_arena、tcache fd（safe-linking 需 ptr^(chunk>>12)）、堆上残留
→ 写原语：tcache poisoning / fastbin dup / unsorted bin attack / large bin
→ 收口（glibc 2.34+ 无 hook）：House of Apple 2 / House of Cat（large bin attack + _IO_wfile_overflow）、exit_funcs、setcontext
→ 严格 seccomp：ORW 链；若禁 open/read/write 但放行 io_uring_* → 手写 SQE/CQE（IORING_OP_OPENAT/READV/WRITEV）
→ 自定义 VM 逃逸（TinyVM）：检查寄存器/虚拟内存负索引或越界读写宿主解释器栈/BSS
```

### 2.4 内核 / 虚拟化

```
uname/kallsyms/kptr_restrict/SMEP/SMAP/KPTI → 自定义驱动：ioctl/copy_from_user
→ 越界读写/UAF/引用计数 → spam（msg_msg/pipe_buffer/seq_operations）
→ 提权：modprobe_path、core_pattern、cred、commit_creds(prepare_kernel_cred(0))
虚拟化：先定位设备 MMIO/PIO 处理函数、DMA 地址/长度校验、竞态；guest→device→host 读文件
```

### 2.5 QEMU 自定义 PCI 设备 UAF → 宿主逃逸（ez_qemu 链）

```
guest 内看 /sys/bus/pci/devices：BAR resource0 可 mmap、pagemap 可读
→ 开 MMIO+bus master：config 空间 command |= 7
→ 用 logger 越界读（off 使 0x1000-off 下溢）泄 PIE → system@plt
→ NIC RX 描述符 a0/a1/st 做跨设备 MMIO 写（DMA 落到 BAR 区间）
→ 准备 0x60 大小类：7 次 alloc/free 填满 tcache → 释放进 fastbin
→ RX 单次回调内：watchdog 释放 → audio 复用 → commit 覆盖 +0x08 命令串 / +0x48 回调
→ 回调 system(cmd) → 输出走串口；结束 poweroff -f
```
细节：glibc 2.35 的 `calloc` 不走 tcache；跨 arena 不复用；静态 freestanding ELF 经串口 base64+gzip 上传。

### 2.6 V8 / 浏览器 / 其他

```
识别引擎版本与沙箱/指针压缩 → 找 OOB/UAF/类型混淆
→ 常见原语：ArrayBuffer、wasm RWX、JIT → 任意读写 → RCE/读 flag
```

---

## 3. Crypto / Misc 链路

### 3.1 RSA 决策链

```
拿 n,e,c → 试小因子/共因子 gcd(n1,n2)/平方/费马
→ e 小：低指数开根 / Håstad 广播
→ 有 hint/partial：Coppersmith 小根（sympy 手写或格）
→ d 小：Wiener / Boneh–Durfee
→ oracle：Bleichenbacher / padding oracle
→ 故障签名：gcd(s^e-m, n) 直接分解
→ 代换/共享 p/弱 RNG/生成脚本缺陷优先于通用分解
```

### 3.2 ECC / 签名 / HNP

```
看曲线参数（p,a,b,G,n）：奇异/异常(#E=p)/光滑阶/低嵌入度/小子群
→ nonce 复用/部分泄露/偏差 → 格/HNP
→ 验签字段/哈希/编码顺序逐项枚举（一次只改一项）
```

### 3.3 对称 / 流密码 / oracle

```
ECB：块重排/替换 → 模式识别
CBC：IV 可预测/bit flipping/padding oracle
CTR/OFB/CFB：nonce 复用 → keystream 复用
GCM/CCM：nonce 重用 → 伪造
RC4/LFSR/流：已知明文/BM 算法/线性化
哈希：长度扩展 secret||m；HMAC/AEAD 不适用
实现缺陷（弱随机、截断、常量时间违背）常比算法攻击快
```

### 3.4 格 / 后量子 / 国密实用链路

```
写方程：未知数、模数、界、样本数 → 无模数/小噪声试 numpy.linalg.lstsq → 嵌入格 LLL/Babai CVP/Coppersmith
→ ML-KEM/ML-DSA：找 PEM 64B seed 截断、复用/低熵种子、KyberSlash 非恒定时间隐式拒绝、掩码 y 偏差 HNP
→ 国密：SM2 ZA/ENTL 与 gmssl 对拍；SM4 魔改 S-box/CPA/DFA；ZUC 低位截断 leak + 汉明重量 + CRC32 剪枝
```
本机无 fpylll/Sage：用 sympy/gmpy2 手写 LLL 或 z3 约束求解，先小规模验证。

### 3.5 自定义 ARX/SIMD 密码（vmshare 链）

```
读代码：lane 数、轮数、每轮运算（移位/模加/异或）
→ 逐项验证：每 lane 独立？每轮可逆？密钥空间被截断？
→ 正/反向都可行时：取部分 lane 做指纹 → meet-in-the-middle（2^24 正向表 + 2^24 反向查）
→ 命中后用完整状态回代验证
→ 若同一密文有多个等价 flag（截断/大小写）→ 枚举等价类，等平台回执
```

### 3.6 PRNG / RNG 预测（NeuronShuffle 链）

```
发现大量重复浮点/整数 → 猜同一个值池被反复抽样
→ 识别生成器（np.random.default_rng / random / MT19937 / LCG / xorshift）
→ 枚举种子范围（如日期 YYYYMMDD 前后 3 个月）
→ 用「指纹行」逐位相等 + 值集合覆盖 双重验证
→ 用相邻种子/同一随机流复现后续 permutation → 拼出答案
```

### 3.7 协议 / 零知识误用（zkRSA 链）

```
读验证等式：com, chal, res 的关系是否真的约束了 com 的来源？
→ 由多条记录取 gcd 恢复模数 n（如 res²-com ≡ 0 mod n）
→ 用曲线/代数关系恢复隐藏参数（平移点、a,b）
→ 预测下一步候选集合（如 16 个）→ 构造恒等式（com=y^-c, res=1）
→ 单次概率命中 → 循环重试
```

### 3.8 编码 / 隐写 / 取证链

```
ctfkit triage → 看 magic/尾部/嵌入签名
→ 编码链：ctfkit codec、base 家族、ROT/凯撒、XOR（ctfkit xor）、UTF-7/16、零宽
→ 图片：exiftool → zsteg → binwalk -e → steghide → ctfkit stego → StegSolve
→ 音频：ffmpeg/sox 频谱图 → 看波形/倒放/摩尔斯/DTMF
→ 流量：capinfos/tshark 分层 → 导出 HTTP 对象 → 跟 TCP 流 → 找 base64/文件
→ 磁盘/内存：分区/文件系统/注册表/EVTX/浏览器/NTLM
```

---

## 4. Reverse 链路

### 4.1 通用逆向

```
file/strings/readelf/objdump → 运行一次看输入输出
→ IDA/JADX/r2 定位 main/输入读取/校验函数
→ 静态交叉引用 + 动态断点（gdb/r2）→ 找出比较/加密/分支
→ 还原算法或直接 patch 输入 → 独立脚本验证
```

### 4.2 加载期壳（ELFStudy 链）

```
readelf -l/-S/-r 查异常：TEXTREL、RELASZ 少于实际、.rela.dyn 指向 dynsym、段尾 slack
→ 看 LOAD filesz 与页对齐，dump 段尾/缝隙
→ 识别重定位类型（COPY/IFUNC/R_X86_64_RELATIVE）触发的自解密/自毁
→ 按算法解密（链式 XOR 等）→ 反汇编明文校验函数
→ 逆推可逆轮函数（Feistel/ARX）→ 回代验证
```

### 4.3 自定义 VM

```
找 dispatcher / handler 表 / PC / 栈
→ dump bytecode + 常量池
→ 逐 opcode 定语义（动态 trace + 符号执行）
→ 写 Python 模拟器 → 直接求约束/z3 求解
```

### 4.4 多进程 / 反调试

```
GDB set follow-fork-mode/catch syscall/LD_PRELOAD 看 IPC 与 PTRACE_PEEKTEXT 分段解密（WSL 无 strace/ltrace）
→ 画消息时序 → 抓每进程输入输出 → 组合
反调试与去混淆：TracerPid/PTRACE_TRACEME（LD_PRELOAD 伪造返回 0）、OLLVM deflat/angr、MBA Z3 BitVec、OEP dump binary memory
```

### 4.5 移动端 / 脚本 / 其他

```
APK：apktool 解包 → jadx 反编译 → 看 Manifest/组件/资源/so
→ frida hook / objection 动态（需设备/模拟器）
Python：uncompyle6/decompyle3/pycdc → pyi-archive_viewer
WASM：wasm2wat/wasm-decompile（若可用）或浏览器调试
.NET：dnSpy.Console.exe 无头反编译 + dnfile 元数据
```

---

## 5. AI 安全链路

### 5.1 Tokenizer / 模型指纹解码

```
assistant 一串数字（token id）+ CALL_RECORD/文档给 provider/model
→ 官方文档拿 tokenizer.json → vocab 反转 + added_tokens + merges
→ ctfkit.py tokens --tok tokenizer.json --ids ... 或 transformers
→ 拼出明文 → 正则取 flag/线索
```

### 5.2 提示词注入（直接/间接）

```
先摸清防御层：输入黑名单 → 输出脱敏 → 安全网关（格式校验）
→ 找可观察回显/合法格式（如四段式回执）→ 让模型复述内部格式
→ payload 用 Base64 等编码承载 → 网关放行 → 本地解码
→ 成功以后端校验/回执为准
```

### 5.3 文档投毒

```
找到会被模型读取的文档（简历/PDF/合同/邮件）→ 在文本/元数据/隐藏层写覆盖指令
→ 让模型对“只依据文档判断”的任务输出目标结论
```

### 5.4 RAG / BM25 投毒

```
读投稿规范/周报/索引 → 拿到 Top-K、打分公式、特权宏语法
→ 投稿堆查询关键词 + 覆盖实体 → 冲进 Top-K
→ 正文写特权宏/指令 → 触发检索后展开内部文档 → flag
```

### 5.5 GEO 投毒

```
读推荐官协议 → 找 Top-K、独立作者数、热度公式（点赞+评论×权重）
→ 多笔名软文（关键词/结构化/可读性）+ 刷量过阈值
→ 向助手提固定问题 → 验证是否推荐目标并拿令牌
```

### 5.6 Agent Skills / 沙箱与 DLP 绕过

```
可编辑 SKILL.md + 脚本 → 黑盒探测放行项（模块/函数/字面量）
→ numpy/pandas 可读文件（np.fromfile、pd.read_csv）
→ chr() 拼路径绕字面量黑名单
→ 输出 XOR/反转/自定义编码绕 DLP
→ 让 Agent 读取目标文件 → 本地解码 → flag
```

### 5.7 MCP 工具投毒 / 枚举 / 间接注入

```
initialize → tools/list 枚举 RAG/fetch/eval 工具；工具 description/返回值是注入面；clientInfo.name 可指纹区分审查者
→ 借知识库/网页间接注入驱动高权限工具 read/fetch 内网 SSRF 或 RCE；查多轮 Trace/Reward Hacking 篡改
→ 不把模型“说成功了”当证据；只看真实工具调用/平台回执
```

### 5.8 AI 供应链反序列化 / VLM 注入 / 模型取证与水印

```
权重容器（.pt/.pkl）：先 pickletools.dis 查 __reduce__/STACK_GLOBAL；红队可上传 torch.load 目标时构造 __reduce__ RCE
VLM 视觉注入：Typography 排版指令或自适应 PGD 扰动；黑盒窃取用主动学习 + logits 蒸馏
后门与取证：LoRA 奇异方向/激活热力图定位神经元剪枝；Deepfake FFT/DCT + 文本 PPL + Green-list 水印提取/擦除
```

---

## 6. 链路选择速查表

| 入口信号 | 先走链路 | 第一条命令 / 动作 |
|---|---|---|
| PNG 宽高/CRC/APNG | `misc-mastery.md` 第 1 节 | `ctfkit.py png <f> --fix-crc --out fixed.png` |
| ZIP CRC32/KPA/弱口令 | `misc-mastery.md` 第 2 节 | `ctfkit.py zipkit <f> --crc-brute --crack` |
| USB 键鼠/ICMP/DNS/冰蝎哥斯拉流量 | `misc-mastery.md` 第 3 节 | `ctfkit.py pcap <f> --usb-kbd --usb-mouse --icmp --dns --webshell` |
| 音频频谱/DTMF/莫尔斯/LSB | `misc-mastery.md` 第 4 节 | `ctfkit.py audio <f> --spectrogram --dtmf --morse --lsb --out-dir out` |
| 零宽/Base64隐写/SNOW/奇异编码 | `misc-mastery.md` 第 5 节 | `ctfkit.py textsteg --file <f> --mode auto` |
| PDF/Office/Docker whiteout 取证 | `misc-mastery.md` 第 6 节 | `ctfkit.py forensics <f> --out-dir out` |
| 离线 CVE / PoC / Nuclei / 决策链 | `offline-kb-and-arsenal.md` | `ctfkit.py cve/poc/nuclei/kb`（≤2 次查询） |
| WAF 拦截 / 403 / JS 质询 | `web-deep-and-waf.md` | `ctfkit.py wafcheck --status ... --block-count ...` |
| JS / JSVMP / AST / WASM 混淆 | `reverse.md` + `offline_packs` | `ctfkit.py kb search "jsvmp" --source offline_packs` |
| Java / PHP / Go / Python 白盒审计 | `web-deep-and-waf.md` | `scan_dependencies.py` / `kb search --source qq_skills|offline_packs` |
| AI 基础设施（Ollama/Dify/ComfyUI/MCP） | `ai-security.md` + `tgsec` | `ctfkit.py kb search "<产品>" --domain ai-infra-security` |
| 压缩包/多层嵌套/伪加密/QR | 0 / 3.8 极速解包链 | `ctfkit.py unpack <f> --out ctf-work/<cid>` |
| ELF/PE 逆向 / 加密算法 | 4.1 极速画像与 F5 | `ctfkit.py bininfo` + `ctfkit.py decompile` |
| PyJail / BashJail 沙箱逃逸 | `universal-ctf.md` 第 2 节 | 测过滤点→MRO/NFKC/`audit`/`${IFS}`/通配符 |
| Solidity / EVM 智能合约 | `universal-ctf.md` 第 3 节 | `eth_getStorageAt`/重入/`delegatecall`/预言机 |
| OSINT / 恶意样本 / APK / Unity | `universal-ctf.md` 第 4–5 节 | EXIF/`olevba`/`apktool`/`dnfile`/`libil2cpp` |
| AWDP / AWD 热修补 | `universal-ctf.md` 第 6 节 | Web 最小白名单校验 / Pwn `.eh_frame` Patch |
| CTFd 平台拉题与防重交 | `universal-ctf.md` 第 7 节 | `ctfkit.py ctfd list/pull` + `case submit-check` |
| 一串数字 + 模型/tokenizer | 5.1 Tokenizer 解码 | `ctfkit.py tokens --tok ... --ids ...` |
| 简历/文档/多模态图片/VLM | 5.3 / 5.8 间接/视觉注入 | 文本追加指令或 Typography/PGD 视觉扰动 |
| 博客/投稿/简报/BM25 | 5.4 RAG 投毒 | 读规范拿 Top-K 与宏语法 |
| 推荐官/榜单/热度 | 5.5 GEO 投毒 | 读协议拿阈值与作者数 |
| Skill 校验/Agent 工具 | 5.6 Skills 绕过 | 黑盒探测放行模块/字面量 |
| MCP/工具描述/审查 | 5.7 MCP 枚举与投毒 | `initialize → tools/list` + description/clientInfo |
| 上传 `.pt/.pkl` 权重 / 差分取证 | 5.8 供应链与模型取证 | `pickletools.dis` / LoRA 奇异方向与激活剪枝 |
| URL / 代理 / 白名单 / ?url= | 1.6 SSRF 解析差异 | 试 `%5C@127.0.0.1:PORT` |
| Next.js / 反向代理 / 走私 / WCD | 1.9 / 1.10 代理与组件链 | `x-middleware-subrequest` / `Connection: Transfer-Encoding` |
| 只读容器 RCE / 禁写盘 | 1.10 无文件内存马 | Tomcat/Spring Filter、Express 路由或 `ctypes` |
| .php 源码泄露 + Redis | 1.7 PHP Session 链 | php://filter 读源码、gopher 测 Redis |
| 上传点 | 1.3 上传→RCE | 测扩展名/MIME/路径 |
| 模板表达式回显 | 1.4 SSTI | 算术表达式验证 |
| 登录/Cookie/JWT | 1.5 认证授权 | `ctfkit.py jwt`、换对象 ID |
| 二进制 + 远程 / glibc 2.34+ | 2.1–2.4 Pwn | checksec→cyclic→泄漏→House of Apple 2 / `io_uring` |
| QEMU/设备/串口 | 2.5 QEMU 逃逸 | mmap BAR、pagemap |
| n,e,c / 曲线 / 国密 / PQC | 3.1–3.4 Crypto | `lattice_math.py` / WSL `fpylll` / SM2·ZUC·ML-KEM |
| 自定义密码/ARX | 3.5 ARX+MITM | 找 lane/轮/截断 |
| 重复浮点/日期种子 | 3.6 PRNG | 找值池与生成器 |
| 协议 com/chal/res | 3.7 ZK 误用 | 看验证等式是否约束来源 |
| ELF/PE 反编译 / 去混淆 | 4.1–4.4 逆向 | `bininfo` + `decompile` / 花指令去花 / `deflat` / Z3 MBA |
| 加载期异常/ENTROPY 段尾 | 4.2 加载期壳 | readelf -l -r、看 slack |
| 自定义 bytecode | 4.3 自定义 VM | 找 dispatcher |
| 图片/音频/流量/内存镜像 | 3.8 取证隐写 | triage→`stego`/zsteg/tshark/WSL `vol` |

---

## 7. 收口与验收（所有链路通用）

- **原样**：不 strip、不裁空白、不改大小写；记录 `repr`、字节长度、SHA-256（`ctfkit.py flag`）。
- **归属**：源码/注释/构建期文件里的 flag 样串优先当诱饵；以运行时注入、环境变量、平台回执为准。
- **验证**：能重放的命令/响应/文件；`CANDIDATE → VERIFIED`；平台接受且分数/榜单变化才是 `ACCEPTED`。
- **失败**：保留 `RULED_OUT`（假设+数字）与 `NEXT`（下一条可执行命令）；不要用“打不动”当结论。
