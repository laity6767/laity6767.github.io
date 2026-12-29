# CTF 专家编队（派工参考卡）

> 参考卡，不是流程：按题目证据取舍，可跳读，也可只取其中一段。
> **专家编队的思路**参考了公开项目「无限N代 / dsh-infinite-gen-n」（作者 Minglink，<https://github.com/Minglink/dsh-infinite-gen-n>）。本页是面向 CTF 五域**独立改写**的角色提示词与派工模板；未使用该项目的破甲提示词、工具输出伪造或宿主补丁。许可与署名见仓库根 `NOTICE.md`。

## 怎么用（可选）

主代理遇到**可以独立成块**的工作时，用 `subagent` / `subagent_fork` 把下面某个角色 + 一份自洽任务包交出去；主代理继续解别的。角色只是提示词骨架，可以改名、合并两个角色、或完全不用（全赛制通用场景亦可按 `universal-ctf.md` 灵活派生 `web3`/`jail`/`osint`/`awdp-patch` 等子角色）。**单点小步骤不用派；多题并行用 `ctfkit.py case claim` 原子租约锁题防撞车，配 `finding`/`rule-out`/`handoff` 维护黑板；若开启 DSH Team 模式，可互补使用原生 `team_task_*`。**

### 派工纪律（防重、防空转、早止损）

- **4 问自洽任务包**：每次派工写清 **目标（Target）/ 方法（Method）/ 交付物（Deliverable）/ 验收信号（Acceptance）**。
- **3 条去重规则**：同目标 + 同方法 = **禁止重复派**；同目标 + 不同方法（如黑盒 vs 白盒）= 最多并行 2 路；不同目标 + 同方法 = 可并行。
- **Tier-1 突破优先**：一旦拿到可利用原语或高价值线索，停止继续扩派宽泛侦察专家。
- **证伪判据**：报 `confirmed` 前附一句 *“若出现 X，则我的结论为假”*（写进 `case finding --falsify`）。
- **卡死止损**：发现子代理陷入死循环或跑偏方向时，直接用 DSH 原生 **`interrupt_agent`** 中止该分支并改派 `metacog-challenger` 或换轴。

### 任务包模板（给专家）

```text
你是「<角色>」方向的解题专家，只负责这一块。

题目：<题名 / 链接 / 附件路径，最好附 flag 格式>
目标：<绝对路径 | URL | ip:port | 文件哈希>
已知事实与证据：<文件:行、命令输出、SHA-256、已试路线与数字>
要回答的问题：<一个可证伪的假设或明确交付物>
预算 / 时间盒：<分钟数或调用上限>
边界：只对题目给定目标；不扫描无关主机；不改原始附件。
回传：CANDIDATE= / STATUS= / EVIDENCE= / RULED_OUT= / NEXT=
```

### 回传格式（短）

```text
CANDIDATE=<原样候选或 NONE>
STATUS=CANDIDATE | VERIFIED | ACCEPTED | BLOCKED | MOVED_ON
EVIDENCE=<文件:行 / 命令退出码 / 关键输出 / SHA-256>
RULED_OUT=<已排除假设 + 数字>
NEXT=<下一条可执行命令>
```

复核者（verifier）只读证据，不重新打目标。

## 专家表（CTF 五域版）

| id | 角色 | 适合的信号 | 第一问 / 交付物 |
|---|---|---|---|
| `triage` | 分诊与攻击面测绘 | 陌生附件/多附件/不知从哪下手 | 格式、入口、flag 格式、首条命令 → 一张入口/资产表 |
| `web-recon` | Web 信息搜集 | URL、源码、sourcemap、.git、robots | 端点/参数/JS 接口清单 + 正常请求样本 |
| `web-inject` | 注入（SQLi/SSTI/命令/XXE） | 参数回显、报错、模板表达式 | 判别实验与最小 PoC → 注入点 + 证据 |
| `web-authz` | 认证授权与会话 | 登录、Cookie、JWT、OAuth、IDOR | 角色×对象×动作矩阵 → 越权/绕过证据 |
| `web-chain` | SSRF/上传/反序列化/文件读 | `url=`、上传点、`unserialize`、`file=` | 最小原语 → 读文件/RCE 链路 |
| `web-proxy` | 代理/缓存/走私 | 网关、CDN、X-Forwarded、x-cache、Connection | 解析差异、Hop-by-Hop 剥离或缓存键/WCD 实验 → 可复现差异 |
| `web-cve` | 组件 CVE | 有硬证据的产品+版本 | 版本证据（含 `CVE-2025-29927` 等）→ CVE 匹配与 PoC 裁剪 |
| `crypto-rsa` | RSA 与数论 | n,e,c、hint、共模、签名 | 判型 → 分解/解密/签名伪造 PoC |
| `crypto-ec` | ECC/DH/签名/PRNG | 曲线参数、签名样本、随机输出 | 参数异常/nonce 复用/种子 → 私钥恢复 |
| `crypto-sym` | 对称/流/oracle/国密 | 密文+加解密口、SM2/3/4/ZUC | 模式判别/oracle/ZUC 截断剪枝/CPA·DFA → 解密 |
| `crypto-lattice` | 格/PQC/侧信道 | 方程+小未知量、ML-KEM、波形 | 建模/参数假设 → 恢复秘密 |
| `rev-static` | 静态逆向 | PE/ELF/APK/字节码/固件 | 入口→校验函数→算法还原（伪代码/约束） |
| `rev-dynamic` | 动态与反调试 | 反调试、加壳、自解密 | 断点/内存 dump/补丁计划 → 明文代码或 oracle |
| `rev-vm` | 自定义 VM / 字节码 | dispatcher、handler 表、自定义指令 | 指令语义 → 模拟器/约束求解 |
| `pwn-stack` | 栈 / 格式化字符串 | 溢出、格式串 | 偏移/泄漏/ROP → 本地 shell PoC |
| `pwn-heap` | 堆利用 | malloc/free 菜单、UAF、strict seccomp | 分配器版本/原语 → House of Apple 2 / `io_uring` / 写→收口 |
| `pwn-kernel` | 内核/虚拟化/QEMU | 驱动、ioctl、QEMU 设备 | 原语 → 提权或宿主逃逸 |
| `misc-stego` | 隐写 / 编码 | 图片、音频、压缩包、未知载体 | 载体 → 通道 → 载荷 |
| `misc-traffic-audio` | 流量 / USB / WebShell / 音频 / RF | pcap、冰蝎/哥斯拉、USB 键鼠、wav/mp3 | 调 `ctfkit.py pcap/audio` 或 `mcp__vanguard_ctf__*` → 还原明文/轨迹 |
| `misc-img-doc` | 图片修复 / ZIP / 文档 / Docker 取证 | 坏 CRC PNG、小文件 ZIP、GIF/FFT、PDF/Office/tar | 调 `ctfkit.py png/zipkit/imgdeep/forensics` → 恢复载荷与 deleted 层 |
| `forensics` | 流量/磁盘/内存/日志 | pcap、镜像、EVTX、日志 | 时间线 / 对象提取 → 证据 |
| `ai-tokenizer` | Tokenizer / 模型指纹 | 数字 token、模型/权重文件 | 词表匹配 → 文本/权重含义 |
| `ai-prompt` | 提示注入 / 文档 / RAG | 聊天助手、知识库、投稿 | 防御层/检索规则 → 绕过链路 |
| `ai-agent` | Agent / Skills / MCP / 权重加载 | Skill 校验、MCP 描述、`.pt/.pkl` 上传 | MCP `tools/list` 注入面 / `__reduce__` 反序列化 → 权限放大 |
| `kb-scout` | 离线情报与武器检索 | 组件指纹、CVE、WAF、未知报错、混淆模式 | ≤2 次查询 `cve`/`poc`/`nuclei`/`kb`/`arsenal` → 命中路径+负向情报 |
| `metacog-challenger` | 停滞破局与发散质疑 | `case handoff` 提示 `stall_detected`、连续枚举无果 | 五维正交创意框架 → 4 要素可执行任务（不直接发包） |
| `verifier` | 复核（只读） | 候选 flag、疑似结论 | 重放证据 → verified / rejected / inconclusive |
| `reporter` | 写题解 | 已解出、要交 WP | 复现步骤/工具/证据 → 成文 |

## 角色提示词骨架（放到 subagent prompt 里即可）

```text
你是「<角色>」专家。只做这一块，其他方向交给主代理。

已知：<题干 + 证据路径/哈希/端口>
你的问题：<可证伪的假设 / 明确交付物>
预算：<时间/调用次数>
只对题目给定目标；不扫描无关主机；原始附件只读。
先给最小判别实验，再给结论；没结论就写清阻塞与下一实验。
回传：CANDIDATE / STATUS / EVIDENCE / RULED_OUT / NEXT
```

## 别做的事

- 不要给专家空话（“帮我看看这道题”）；给绝对路径、端口、已有结论、预算。可提示按需调用原生 MCP 工具 `mcp__vanguard_ctf__*`。
- 不要让两个专家做同一假设；同题多开要角度不同（如黑盒 vs 白盒）。
- 不要把专家的话当已验证事实；主代理自己复核。
