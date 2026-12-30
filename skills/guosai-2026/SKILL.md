---
name: guosai-2026
description: 全赛制通用 CTF 极速解题索引（v2026.27.1，单模型全程锁定，配套 @local/dsh-ctf 1.10.0-vanguard 工作台：动态性能调控与自动卸载、AES-256-GCM 平台账号托管）：全赛道路由、18 份按需参考、ctf-mobile、user-ctf-handbooks + ookini-ctf-skills + ljagiello(2026-12-24)、42 子命令 ctfkit/reconkit/misckit/kbkit/aikit/remote_exec（含 sysload、WinRM/SSH 远程 Windows/Linux 算力联动 --python、pcap --vnc/--fix-pcap、zipkit --hashcat、png 正倒序尾部雕刻、protobuf、webrecon/finger/jsrecon、18 类 SAST+SCA 白盒 audit、custom b64.b64 HMAC session、AI linear-audit+Fisher 采样与水印取证、KDBX4/Marshal/7z/SQLite WAL/etcd 取证、wslrun、case brief）、32 子命令 lattice_math、eager vanguard_ctf MCP（29 工具开箱直调）、28 专家角色指针。是助力地图而非流程限制，按需要取用。
---

# VANGUARD · 全赛制 CTF 索引（地图，不是流程）

**这份技能是参考地图，不是脚本。** 这些工具和资料都是助力而非限制——你已有明确判断或手写脚本更快时直接解题，不必绕工具；只有需要索引、战术清单、近期考情或通用赛道指南时才从这里或 `references/`（绝对目录：`<DSH_HOME>/local-bundles/dsh-guosai-preset\skills\guosai-2026\references\`）取用。不必通读，也不必按顺序，任何一段都可以直接用或跳过。

| 赛道 / 主域 | 常用技能 | 参考 |
|---|---|---|
| 密码学及杂项 | `ctf-crypto` / `ctf-misc` / `ctf-forensics` / `ctf-flag-format-recovery` | `references/crypto-misc.md`、`references/misc-mastery.md` |
| Web 安全 | `ctf-web` | `references/web.md`、`references/web-deep-and-waf.md` |
| 逆向工程 | `ctf-reverse` | `references/reverse.md` |
| Pwn | `ctf-pwn` | `references/pwn.md`（内核/虚拟化见第 5、7 节） |
| AI 安全 | `ctf-ai-ml` | `references/ai-security.md` |
| Blockchain / Web3 | `ctf-crypto` / `ctf-misc` / `ctf-web` | `references/universal-ctf.md` |
| Hardware / IoT / RF | `ctf-misc` / `ctf-reverse` / `ctf-forensics` | `references/misc-mastery.md`、`references/universal-ctf.md` |
| Enterprise IR / Forensics | `ctf-forensics` / `ctf-misc` / `ctf-malware` | `references/misc-mastery.md` |
| 云原生/生产评测/多槽编排 | `ctf-web` / `ctf-competition-playbook` | `references/cloud-and-benchmark-ops.md` |
| 全赛制通用赛道（Mobile/OSINT/AWDP） | `ctf-mobile` / `ctf-osint` / `ctf-malware` / `android-pentesting-tricks` / `awdp` / `awd-patch-kali` | `references/universal-ctf.md`、`references/remote-gui-and-triage.md` |

平台、编排与卫生：`ctf-fast-triage`（陌生附件分流）、`ctf-platform-ops`（CTFd/浏览器拉题提交）、`ctf-competition-playbook`（停滞治理）、`ctf-agent-orchestration`（多题并行）、`ctf-offline-arsenal`（断网坑）、`ctf-writeup`（写 WP）。

## 去哪里查什么
- 高难度赛题治理、提速纪律与最后一公里排查（禁 `Start-Sleep` 轮询、`MAIN` 不单题深挖、15–20m 时间盒+`interrupt_agent`、单模型清上下文 `case brief` + 同模双正交视角 + 10m 检核 + 1s 自检、单 `client.py`、容器 `/proc/1/environ`/网络拓扑核验）：`references/hard-challenge-playbook.md`
- 组件指纹、CVE 元数据分诊与白盒代码审计（49K 被动规则 + Favicon MMH3 + `disabled_anchors` 治理、`audit` SAST+SCA + 权限六档矩阵 + 可达性复核 + `audit_worklist`）：`references/code-audit-and-cve-triage.md`
- 云原生/生产级评测/多槽调度/P0 清单/公平竞赛红线（`webrecon`/`portscan`/`cloudcheck`、`case observe|postmortem|handoff`、主动压缩与 `< /dev/null` 超时卫生）：`references/cloud-and-benchmark-ops.md`
- MISC 9 域王者手册（PNG 宽高/CRC/APNG、ZIP O(1) CRC32/KPA、位平面/FFT/盲水印/QR、音频 DTMF/Morse/频谱、USB/ICMP/DNS/冰蝎哥斯拉、零宽/B64隐写/SNOW、PDF/Office/Docker whiteout、`vanguard_ctf` MCP）：`references/misc-mastery.md`
- 离线情报检索 / ARTEX 武器库 / 防并发黑板（213K CVE / 9.5K PoC / 14.5K Nuclei / 27.5K TGSEC / 9K 决策链 / 独立脚本）：`references/offline-kb-and-arsenal.md`
- Web 深度利用矩阵与 13 厂商 WAF 绕过（XSLT/SSI/LDAP/XPath/HPP/类型混淆/H2 竞争/JNDI/Env-Var/SPA Stub/白盒）：`references/web-deep-and-waf.md`
- 全赛制通用打法（60 秒链 / Jail / Web3 / OSINT / Malware / Mobile / AWDP / 抢分）：`references/universal-ctf.md`
- 静默端口 / VNC / 屏幕分诊 / OCR / TOTP / 三态证据与 Pwn 矩阵：`references/remote-gui-and-triage.md`
- 工具准备 / 本机命令 / WSL `/tmp` 提速：`references/toolchain.md`
- 端到端链路（入口信号 → 判别 → 原语 → 收口；第 6 节是速查表）：`references/attack-chains.md`
- 2025–2026 近期赛题与 WP 观察：`references/recent-trends-2026.md`
- 公开练手源与离线演练：`references/practice-sources.md`
- 专家编队（28 个可派给 subagent 的 CTF 角色 + 任务包模板 + `interrupt_agent`）：`references/specialist-roster.md`
- 五域专项知识：`references/{crypto-misc,web,reverse,pwn,ai-security}.md`

已装 `ctf-*` 技能给全量技巧，本包参考给高频考纲判别与极速工具链。**这些都是资料，不是规矩**——与题目证据冲突时以证据为准。

## 极速本地工具速查
- 主工具箱：`python -I <DSH_HOME>/local-bundles/dsh-guosai-preset\tools\ctfkit.py`（42 子命令，含 `sysload`、`protobuf`、`reconkit.py`、`remote_exec.py`、`misckit.py`、`kbkit.py` 与 `aikit.py`）+ 原生 **`vanguard_ctf`** MCP（**`toolLoading: eager`**，29 项 `mcp__vanguard_ctf__*` 工具开箱直调，含 `doctor_arsenal(view="sysload")` 动态资源遥测、`pwnprobe` 统一观测/批处理、`remote_server_ops` WinRM/SSH `--python` 与全部新参数对齐）
  - **远程交互式 Pwn 观测入口（默认加速，不是限制）**：优先用全局 eager MCP `mcp__pwnprobe__pwnprobe(action=...)`（所有 profile 自动加载；桌面 guosai 也可用 `mcp__vanguard_ctf__pwnprobe`），或 `python -I <DSH_HOME>/local-bundles/dsh-guosai-preset\tools\pwnprobe.py doctor|probe|batch|summary|show|hypothesis|decision`。单次用 `probe`，多项/重复用 `batch`（默认并发 1、可 `--resume`、遇环境错误默认停队列），同连接多轮用 `pwn_session`，任务状态用 `pwn_task`，实验审计用 `pwn_critic`，结果用 `summary`/`show`；统一 JSONL 观测含版本/代码哈希、多标签、未知 cluster、环境错误单列、artifact 落盘。盲测/受控测试推荐优先使用该入口；直接使用其他脚本或手写方案仍允许。新会话以 `startup.jsonl` 的实际版本/哈希/模块路径确认加载。
  - `png|zipkit|imgdeep|audio|pcap|textsteg|forensics`：7 大 MISC 专武（IHDR CRC32/`--fix-height-from-idat`/PLTE/正倒序尾部雕刻 `--out-dir`、O(1) 1–6B ZIP CRC32/KPA/`--hashcat` 去前缀&`-m 17225`/`--fix-rar`/`--nested-out`、位平面/XOR/FFT/盲水印/GIF拼条/BMP/QR/`--arnold`/`--xy-coords`/`--xor-with`/`--tupper`/`--fix-jpg-height`、24-bit WAV/RIFF/频谱/DTMF/莫尔斯/LSB/`--mp3-bits`/`--wave-bin`/`--cepstrum`、USB/`--icmp` 十六进制与 marshal 识别/DNS/`--vnc`（`$vnc$*`+CutText）/`--fix-pcap`/`--streams`/`--sqli-blind`/`--ttl`/QUIC `--tls-keylog`/TLS/WebShell、零宽/B64与`b32steg`/SNOW/`ttl`/`xxencode`/`unicode_escape`/`cloud_shadow`/`tap_code`/`qwerty`/`affine`、PDF/Office隐藏文字/Docker/`git|evtx(含Sysmon)|reg|weblog|kdbx|marshal|7z`/SQLite+`-wal`/`etcd` BoltDB）；
  - `protobuf <file_or_hex> [--hex] [--max-depth 6]`（MCP `protobuf_decode`）：纯标准库无 `.proto` 线协议解码器（嵌套消息递归、`schema_guess`、字符串与 flag 提取）；
  - `cve|poc|nuclei|kb|arsenal|wafcheck`：213K 离线 CVE、9.5K 实测 PoC 与负向情报、14.5K Nuclei 模板、统一 FTS5 + DSH 解包 `rg.exe`（TGSEC/`chains-*`/JS 逆向/2026 AI/GHSA/DeFi/**`user-ctf-handbooks` TMCS+叁玖 12 章** + **`ookini-ctf-skills`**）、ARTEX + `<可选外部工具目录>` 本地武器库与 13 厂商 WAF 指纹矩阵（按需检索，避免无意义重复）；
  - `unpack <file> --out <dir> [--password P]`：递归安全解包（ZIP/TAR/GZ/BZ2/XZ/原生 `.7z` via `py7zr`）+ 自动修 ZIP 伪加密 & GBK 中文名 + 批量分诊/多引擎 QR；
  - `aiforensics inspect|diff|data|watermark|linear-audit`（AI 模型/数据/水印静态安全取证：pickle/PyTorch/safetensors/npz/npy/ONNX/H5/GGUF 抵消通道与 LSB、双模型 SVD 低秩差分含 `.npy`/`.npz`、数据集分位数/相关性/泄露/重叠、统计文本水印与 JS 散度对比、中心化对数概率最小二乘 `linear-audit` 与 `--suggest-k` Fisher 采样建议；MCP `ai_model_forensics`）、`session`（Flask `itsdangerous`/Django `signed_cookies` 含 `--salt`/自定义 `<b64_json>.<b64_sig>` HMAC 含 `--kdf-salt` & `--kdf-hex`/PHP/Java/JWT）、`audit`（白盒 SAST+SCA：28 扩展名、多框架路由、18 类 Sink/防御标签含 `default_secret`/`subprocess_shell`/`ssrf_ip_check`/`blacklist_filter`、7 类依赖清单解析 + 只读 `cve.db` 关联提示 + `audit_worklist`）；
  - `bininfo <bin>`：ELF/PE 保护项、**25 项加密常量**、`runtime_hints`/`antidebug_hints`/自定义 Base64 表、ELF `interpreter`/`rpath_runpath`/`glibc_version_hint`/`gnu_build_id`/`seccomp_detected`/`libc_key_symbols`/`custom_sections`/`pwn_dangerous_imports`、`pwn_hints`、PE `.NET CLR`/`tls_callbacks`/`overlay`/`windows_analysis_hints`、`pyinstaller_detected`；
  - `decompile <bin> --out-dir <dir>`：调用 IDA Pro 9.2 `idat.exe` 无头导出 Hex-Rays F5 伪代码、**`segments` 与 `imports`** 及字符串交叉引用；
  - `netprobe <host> <port>`（连通性 + 静默协议主动问候）、`vnc probe|shot|act`（RFB 3.8 DES 位反转认证与 X11 DSL）、`screen ascii|diff|crop|qr-prep|ocr|info`（像素差、`zxingcpp` 与 `rapidocr`）、`totp`（Base32/`otpauth://` 时间偏移扫描）；
  - `stego <img > --deep`（元数据、`zxingcpp` QR 解码、RGBA Alpha & 交错 LSB）、`codec`（含 Base58 与多层递归链路解包 `--max-depth`）、`xor`、`tokens`、`jwt`、`triage`、`sysload`（动态资源调度与自动卸载遥测）、`doctor`、`flag`；
  - `webrecon <url> [--deep] [--wait-ready N]`（一跳 HTTP 指纹、Favicon MMH3 + 被动 49K 规则匹配、`js_sourcemaps`/`js_config_keys`、代理/缓存头 `Via`/`X-Cache`/`Age`/`Vary`/`Cache-Control`、自动解析 `robots_paths`/`sitemap_paths`/`observed_dirs`、`infra_health_warnings` 后端 DNS/DB/网关故障告警、保留多条 `Set-Cookie`、无重定向抓 3xx `Location`、失败不入缓存、随机双路径通配 200 基准校准、32–70 路径并发探测、表单/JS 路由提取与 300s 本地缓存；MCP `web_quick_recon`）、`finger [url] [--deep-dirs] [--title/--header/--body/--favicon-hash]`（在线/离线双模 49K 规则被动指纹与 `FingerDir.yaml` 只读检查；MCP `web_fingerprint`）、`jsrecon <url_or_dir> [--max-js 16] [--out-dir D]`（静态 JS/SPA 1-hop chunk 发现、路由/sourcemap/键名提取及分段 Base64 数组 `.join("")` / `atob` / `Buffer.from` 解码；MCP `web_js_recon`）、`portscan <host> [--ports ...] [--wait-ready N]`（37 常见端口并发 TCP 探测与快 banner 读取；MCP `net_port_scan`）、`cloudcheck <url_or_dir>`（只读 S3/OSS/Azure SAS/OIDC 与本地 IAM/K8s 行内+块列表 RBAC/Docker/Terraform 配置审计；MCP `cloud_config_audit`）、`wslrun [--cmd|--script|--stdin] [--stage P] [--workdir W] [--timeout N]`（零引号破坏、CRLF→LF、`stdin=/dev/null` 并可选拷入 `/tmp` 的安全 WSL 执行器；MCP `wsl_safe_run`）；
  - `case init|list|set|claim|finding|rule-out|retest|observe|postmortem|handoff|brief|reject|submit-check`（防并发锁黑板、Guardian 自动降级门闩、负向情报、时间盒/重复签名门控 `observe`、失败复盘 `postmortem`、五节 `handoff_5sec` 快照、紧凑子代理任务简报 `brief` 与防重交）、`ctfd list|pull`（仅读 `CTF_TOKEN` 环境变量）。
- 格密码与数论：`python -I <DSH_HOME>/local-bundles/dsh-guosai-preset\tools\lattice_math.py lll|cvp|wiener|common-mod|hastad|fermat|crt|bsgs|knapsack|coppersmith|known-factor|lcg-crack|gf-solve|berlekamp-welch|ortho-hss|ecc-solve|hnp-solve|bm-lfsr|franklin-reiter|cpa-aes|mt19937|lwe-solve|pollard-p1|pollard-rho|rsa-dp-leak|small-order|rsa-pad-root|ckks-inspect|dlog-ph|stream-xor|batch-gcd|mod-sqrt`（`gmpy2` 加速，32 子命令）或 WSL `fpylll` / 远端 Windows `yafu`。
- WSL Kali 已装 `qemu-system-x86_64`、`gdb-multiarch`、`strace`、`ltrace`、`fpylll`、`vol`（Volatility 3）、`upx`、`r2`、`zsteg`、`binwalk`；重 I/O 先拷入 WSL `/tmp/ctf-*` 执行。

## 需要判别时，可以问自己
- Crypto/Misc：原语/载体是什么？有 oracle/复用/泄露吗？先判容器，还是用 `lattice_math`/`fpylll` 建模？
- Web：先抓一条正常请求——自研业务 / 真实组件 CVE / bot / 代理缓存 / 供应链，哪一类？
- Reverse/Malware/Mobile：先 `bininfo` + `decompile` 拿伪代码和常量指纹，再决定动态断点或约束求解。
- Pwn：保护、输入协议、首个内存原语和泄露源是什么？跨架构/内核直接起 WSL `qemu-system-x86_64` + `gdb-multiarch`。
- AI：模型取证、黑盒行为、对抗样本，还是提示/工具/MCP/Pickle 攻防？

（这些只是起点，不是固定路线。）

## 可选的好习惯
- 原始附件只读，每题副本、脚本与扫描日志统一放在 `ctf-work/<cid>/`（不散放仓库根目录或 Python venv 旁）；留下证据（命令、输出、数字、文件）。
- 复杂题可用 `ctfkit.py case` 记账与排重；并行只对独立题或独立角度用 `subagent`，复核者只读证据。
- 长计算或目录扫描（建议 `ffuf -maxtime 45` 或先行查看 `webrecon` 的 `robots_paths`/`observed_dirs`）放后台 job，用 `job_output` 收；等待时做别的题。

## 证据与收口
- 候选保留精确字节（`repr`、长度、SHA-256；`ctfkit.py flag`），不自动 strip/大小写折叠/归一化。
- 状态：`CANDIDATE` → 独立复现为 `VERIFIED` → 平台接受且分数/榜单回读才是 `ACCEPTED`；提交前用 `case submit-check` 防重交。
- 平台响应含糊时记录原文，禁止盲猜重提；格式疑似有误加载 `ctf-flag-format-recovery`。
- 源码、示例、环境里的 flag 样串默认当诱饵。
- `BLOCKED` = 外部故障；`MOVED_ON` = 撞时间盒但仍有未试角度。

## 配套工作台插件
- 配套 DSH CTF 工作台插件（`@local/dsh-ctf`，已安装于 `<DSH_HOME>/local-bundles/dsh-ctf`）：侧栏「🔑 账号托管」支持 AES-256-GCM 加密托管多平台账号/密码/Token/Cookie（前端永不回显明文，仅 `agent0` 通过 `ctf_platform_credentials` 读取，解题子会话隔离）、自适应拉题/检查新题、独立题目录与 `guosai2026` 预设绑定、总 WP（MD/DOCX/PDF）导出。

## 规则优先
当届规则禁止或限制 AI 辅助时，立即停手告知用户，不绕过。
