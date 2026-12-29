# 本机工具准备与工具链（CTF 作战手册）

> 参考卡，不是流程：按题目证据取舍，可跳读，也可只取其中一段。

> 盘点时间 2026-12-17，以实测为准（先跑 `ctfkit.py doctor`）。本页回答三件事：**手上有什么 → 怎么调 → 怎么串成链**。缺的工具不要硬等，先用已有 Python 库实现最小实验。

## 0. 30 秒自检

```powershell
python -I <DSH_HOME>/local-bundles/dsh-guosai-preset\tools\ctfkit.py doctor
```

`doctor` 输出：Python 路径/版本、关键库版本（angr/z3/pycryptodome/sympy/gmpy2/torch/transformers/tokenizers/…）、命令所在路径、IDA/JADX 是否存在、WSL Kali 是否带 r2/gdb/python3/file。

## 1. 四套环境

### 1.1 Windows Python（主环境）

`python` = `python3` = `python`（3.12.0，770+ 包，`python -I` 可用，`PYTHONIOENCODING=utf-8`）。

| 用途 | 已装（可 import / 有 CLI） |
|---|---|
| 二进制/利用 | `pwntools`（`pwn`、`checksec`、`ROPgadget`、`ropper`、`cyclic`、`asm`、`disasm`、`shellcraft`、`constgrep`、`hex`、`unhex`、`pwnstrip`）、`angr`、`capstone`、`unicorn`、`keystone`、`lief`、`pefile`、`pyelftools`、`qiling`、`dnfile`（.NET 元数据） |
| 移动端 | `androguard`、`apkid`、`apkinspector`、`apkleaks`、`frida`/`frida-tools`、`objection`、`adb`(PATH)、`apktool`(PATH)、`jadx`(见 1.4) |
| 反编译 | `uncompyle6`、`decompyle3`、`pyinstaller`（`pyi-archive_viewer` 拆 pyinstaller 包）、`vmlinux-to-elf`（vmlinuz→ELF） |
| 密码 | `pycryptodome`/`pycryptodomex`、`cryptography`、`gmssl`、`sympy`、`gmpy2`、`z3-solver`（**无 SageMath、无 fpylll**） |
| 数据/ML/AI | `numpy`、`pandas`、`scipy`、`scikit-learn`、`scikit-image`、`PIL`、`opencv-python`、`onnx`、`onnxruntime`、`h5py`、`torch`/`torchvision`、`transformers`、`tokenizers`、`tiktoken`、`safetensors`、`torchattacks`、`torchmetrics`、`tensorflow`、`openai`、`anthropic`、`garak` |
| 图像/OCR/码 | `zxingcpp`（3.0.0，抗反色/旋转/模糊）、`pyzbar`、`qrcode`、`rapidocr-onnxruntime`（1.4.4）、`ddddocr`、`cnocr`、`easyocr`、`ImageHash` |
| 取证/隐写 | `scapy`、`impacket`、`dpkt`、`pypykatz`、`minidump`、`python-evtx`、`regipy`、`stegoveritas`、`stegano`、`xxhash`、`zstandard` |
| Web | `requests`、`httpx`、`sqlmap`、`arjun`、`wafw00f`、`flask-unsign`、`playwright`、`semgrep` |

### 1.2 Windows 命令行（PATH 或已知目录）

- 编译/调试：`gcc`、`g++`、`gdb`、`objdump`、`readelf`、`strings`、`nm` → `D:\MinGw\mingw64\bin\`（有 gcc 可编静态/动态样本；**无 make/cmake**）
- 语言：`java`/`javac`、`node`/`npm`、`go`、`rustc`/`cargo`、`php`、`git`
- 网络/系统：`curl`、`wget`、`nmap`、`ncat`、`ssh`、`scp`、`docker`、`wsl`、`openssl`、`sqlmap`、`ffuf`、`gobuster`
- 媒体：`ffmpeg`、`sox`、`magick`（ImageMagick）
- 取证/流量：`tshark`、`exiftool`、`yara`、`jq`、`7z`、`apktool`、`adb`（Windows `ctfkit.py doctor` 实测 26/26 命令已在 PATH）
- BTFly scoop shims（`<可选外部参考工具>-2.8.0-win64\data\tools\windows\scoop\shims`，已在 PATH）：`capinfos`、`dumpcap`、`editcap`、`mergecap`、`text2pcap`、`rawshark`、`wireshark`、`nping`、`sox`、`yara`/`yarac`、`jq`、`gpg`、`innounp`
- **缺少**：`make`、`cmake`、`perl`、`ruby`、`x64dbg`、Ghidra、`upx`、`tesseract`、`zbarimg`、`vol`/`volatility3`（Windows 侧；其中 `upx`/`vol`/`zbarimg`/`make`/`perl`/`ruby`/`tesseract`/`snow`/`stegseek`/`qpdf`/`multimon-ng`/`minimodem`/`qemu-x86_64`/`qemu-arm` 在 WSL Kali 已装）。
- **已接入 `<可选外部工具目录>` 本地黄金工具**（详见 `ctfkit.py arsenal`）：`dnSpy.Console.exe`（无头 `.NET` 反编译）、`pcapfix.exe`、`etl2pcapng.exe`、`USBFlow_Soer.exe`、`cshttpdecrypt.exe`、`SerializationDumper (s.jar)`、`cfr-0.152.jar`、`aircrack-ng.exe`/`airdecap-ng.exe`、`sox.exe`、`DeepSound.exe`、`flac.exe`、`snow.exe`（`<DSH_HOME>/offline-corpus\bin\snow.exe`）、`crc32.py`、`pdf-parser_V0_6_5.py`、`ZipCenOp.jar`、`400W`/`6000`/`敏感文件` 字典；Windows venv 已补装 **`oletools`、`mutagen`、`base45`**。

### 1.3 WSL Kali（Linux 工具主入口）

调用：`wsl -d Kali-Linux -- bash -lc '<命令>'`（或用 PowerShell stdin 管道 `@' ... '@ | wsl -d Kali-Linux -- bash` 零转义传多行脚本）；Windows 路径在 WSL 内是 `/mnt/e/...`、`/mnt/d/...`。

| 类 | 工具（实测在 PATH） |
|---|---|
| 逆向/编译/虚拟化 | `r2`、`rizin`、`gdb`（GEF + `/opt/pwndbg`）、`gdb-multiarch`、`qemu-system-x86_64`、`strace`、`ltrace`、`objdump`、`readelf`、`strings`、`file`、`binwalk`、`upx`、`one_gadget`、`patchelf`、`checksec`、`ROPgadget`、`ropper`、`seccomp-tools`、`make`、`cmake`、`gcc`/`g++` |
| 隐写/取证 | `vol`（Volatility 3 2.28.2，`/usr/local/bin/vol`）、`exiftool`、`zsteg`、`steghide`、`stegseek`、`foremost`、`pngcheck`、`qrencode`、`zbarimg`、`tesseract`、`qpdf`、`snow`、`multimon-ng`、`minimodem`、`fls`/`icat`（Sleuth Kit）、`testdisk`、`dcfldd`、`john`、`hashcat`、`tshark`、`tcpdump`、`xxd`、`sqlite3`、`unrar`；已解压 **`/usr/share/wordlists/rockyou.txt`**（134 MB） |
| 网络/Web | `curl`、`wget`、`socat`、`nc`、`ncat`、`dig`、`dirb`、`ffuf`、`nuclei`、`nikto`、`whatweb`、`wpscan` |
| 语言/包 | `python3`（已装 `fpylll 0.6.4`、`pwn`、`z3`、`Crypto`、`sympy`、`gmpy2`、`volatility3`、`capstone`、`unicorn`、`PIL`、`scipy`、`numpy`、`requests`；无 `sage`、`angr` 在 `/opt/angr-venv`）、`pip3`、`php`、`perl`、`ruby`、`node`、`go` |
| /opt | `angr-venv`、`pwndbg`、`firmware-mod-kit`、`pycdc`、`RsaCtfTool`、`stegsolve`（`StegSolve-1.4.jar`）、`vh-tools`、`xplico` |
| **已补齐/仍缺** | 已补齐 **`qemu-user`**（`qemu-x86_64`/`qemu-arm`）、`stegseek`、`qpdf`、`tesseract`、`multimon-ng`、`minimodem`、`snow`、`rockyou.txt`；仅余 `ilspycmd` 与 `sage`（用 `lattice_math.py` + `fpylll` 替代）。 |

### 1.4 GUI/重型工具

- IDA Pro 9.2：`<可选 IDA Pro>`（GUI）、`<可选 VANGUARD_IDA_EXE>`（已集成无头 Hex-Rays F5 一键导出：`ctfkit.py decompile chall --out-dir ...` + `ida_dump.py`）
- JADX 1.5.6：`<可选 jadx-gui>`
- StegSolve：Kali `/opt/stegsolve/StegSolve-1.4.jar`（`java -jar`）
- **DSH 0.3.0/0.4.0 原生 MCP 服务**：已启用 **`mcp-vanguard-ctf`**（`vanguard_mcp.py`，stdio，**`toolLoading: eager`**，**28 项** CTF/MISC/AI/Web/Cloud/WSL/Remote/KB 工具开箱直调，含 `remote_server_ops` WinRM `--python`、`ai_model_forensics` `linear-audit`、`misc_forensics` `kdbx`/`marshal`/`7z`、`misc_pcap_analyze` `fix_pcap`、`misc_png_inspect` `out_dir`）；预挂 GUI 依赖 **`mcp-ida-pro`**（`127.0.0.1:13337/mcp`）与 **`mcp-jadx`**（`run_jadx_mcp.py`），默认 `disabled: true` + `on-demand`。
- **`.NET` 无头反编译**：已接入 `dnSpy.Console.exe`（见 `ctfkit.py arsenal --category reverse`）。

### 1.4.1 DSH 0.4.0-rc.1 原生运行时特性

- **命令超时自动转后台 + 唤醒回投**：`tool-bash` / `tool-pwsh` 已开启 `enableRunInBackground: true` 与 `promoteOnTimeout: true`；长耗时扫描/爆破/符号执行不再被强杀，而是自动转为后台任务并由 `tool-jobs`（`waitTimeoutMs: 45000`、`maxWaitTimeoutMs: 600000`、`completionDelivery: wakeup`、`inlineOutputBytes: 16384`）在完成时自动唤醒当前会话。
- **长程目标自动续跑（`/goal`）**：预设已挂载 `command-goal` + `tool-goal`（`blockedAfterConsecutiveRounds: 5`），复杂多阶段题目可用 `/goal` 跨轮自动续跑直至达成或连续 5 轮受阻。
- **文档与办公附件渲染（`office` → `tool-document`）**：预设已挂载 `@deepseek-ai/dsh-tool-document`，日常零提示词开销；遇 DOCX/XLSX/PPTX/PDF 隐写或取证附件时加载 `office` 技能即可按需激活内置 LibreOfficeKit 渲染/转换/重算。
- **Host 层原生增强（零重复挂载）**：DSH `0.4.0-rc.1` Host 已启用 `image-offload`（图片超预算自动将最老截图/频谱图替换为占位符并重试）、`repeat-tool-reminder`（连续重复调用提醒）、`agent-team`（共享任务 DAG）与 `timeout-policy`/`spill-policy`。
- **0.4.0 压缩策略**：`compaction-basic` 已切换为 `retainTail: false` 检查点对话引用模式（`thresholdRatio: 0.78`、`headroomTokens: 32768`、`minSummaryTokens: 8192`、`quoteRatio: 0.20`、`quoteTokens: 49152`、`includeFailedToolCalls: true`），避免忽略 `retainRatio` 或触发输出空间校验错误。

### 1.5 本地离线武器库、高速检索引擎与精选独立脚本（v2026.14.1）

- **离线库与检索**（`ctfkit.py cve|poc|nuclei|kb|arsenal|wafcheck`，详见 `references/offline-kb-and-arsenal.md`）：
  - `cve.db`（213,274 条 CVE，至 2026-09）、`knowledge.db`（9,580 条实测 PoC 与负向情报）、`~/nuclei-templates`（14,506 份 YAML 模板）、`vanguard-corpus.sqlite`（统一增量 FTS5 索引，含中文子串召回与别名合并）；
  - DSH 解包 `rg.exe`（`rg`）。
- **ARTEX 原生 Windows 武器**（`<可选 VANGUARD_ARTEX_ROOT>\app\data\tools\`，`ctfkit.py arsenal` 自动探测）：`nuclei.exe`（加 `-t <本地目录> -duc`）、`ffuf.exe`、`fscan.exe`、`gogo.exe`、`subfinder.exe`、`naabu.exe`、`dnsx.exe`、`gospider.exe`、`chisel.exe`、`frpc.exe`、`frps.exe`、`ligolo-agent.exe`、`laZagne.exe`、`mimikatz.exe`、`7zr.exe`、`sqlmap.cmd`、`nxc.cmd`、`pypykatz.cmd`、`UnityPy.exe`、`ddddocr.exe`、`impacket`（`python313\Scripts\`）；无后缀 PE（`httpx`/`katana`/`suo5`/`ligolo-proxy`）用 `subprocess.Popen` 或 PowerShell `&` 调用；7 份本地字典（最大 880K 行）。
- **精选独立脚本与 6 套离线包**（`<DSH_HOME>/offline-corpus\`）：`tools\` 含 `java-vuln-scanner`、`smuggling_probe.py`、`sqlite/mft/lnk/prefetch_forensics.py`、`elf_analyzer.py`、`container_escape_check.py`、`webshell/bash_obfuscation.py`；`packs\` 含 `hello-js-reverse`、`jsr-reverse`、`secknowledge-2026-ai`、`ghsa-go-python-audit`、`defihacklabs-web3`、**`user-ctf-handbooks`（TMCS Misc/Web + 叁玖 CTFMisc 12 章）**。

### 1.6 批量只读诊断、被动指纹、JS 静态解包、白盒 SAST+SCA、Protobuf、WSL-Kali 与远程 Linux/Windows SSH/SFTP 算力联动（`reconkit.py` / `remote_exec.py` / `ctfkit.py` / `misckit.py`，v2026.27.1）

- `ctfkit.py pcap <file> --vnc`（MCP `misc_pcap_analyze(vnc=true)`）：解析 RFB 3.3/3.7/3.8 Security Type 2 的 16B challenge/response（直出 `john --format=vnc` 可用 `$vnc$*` 哈希）与 `ClientCutText`/`ServerCutText`。
- `ctfkit.py zipkit <file> --hashcat`（MCP `misc_zip_attack(hashcat=true)`）：检测 ZipCrypto/WinZip AES 与 bit-3 数据描述符，推荐准确 `-m 13600/17225/17200/17210/17220` 并自动剥离 `zip2john` 前置 `filename:` 前缀。
- `ctfkit.py png <file> --out-dir <dir>`：同步检测并雕刻 `IEND` 尾部正向及字节倒序（`trailing[::-1]`）嵌入的 JPEG/PNG/ZIP。
- **配套 DSH CTF 工作台插件（`@local/dsh-ctf` `1.10.0-vanguard`，`<DSH_HOME>/local-bundles/dsh-ctf`）**：内置 **DSH 模型直读调控与报错容灾中心（`lib/model_control.js`，支持统一/分角色/单题切换、强制中断切换与备用链防抖自动切换）+ 侧栏直达「一键开始/一键结束」+ Rust 零依赖原生核心（`bin/dsh-ctf-core.exe`，Win32 注册表 FFI + 原生目录树/SHA-256）+ SSE 事件驱动增量 `rev` 同步 + 独立「CTF 设置中心」弹窗**；提供加密凭据托管、24 类网盘联动、**WSL-Kali** + **远程 Linux/Windows SSH/SFTP** 算力联动、多平台指纹与加密适配器极速直连（CTFd / GZCTF / CyberRange / H1ve / Generic）、先交 Flag 再关容器并发轮转、Flag 格式软校验与一题一 Agent 不限并发。

- `ctfkit.py protobuf <file_or_hex> [--hex] [--max-depth 6]`（MCP `protobuf_decode`）：纯标准库无 `.proto` 线协议解码器（varint/zigzag、fixed32/64、UTF-8、递归嵌套消息、`schema_guess` 与 flag 提取）。
- `ctfkit.py aiforensics watermark <file> [--compare <ref>]`（MCP `ai_model_forensics(action="watermark")`）：统计文本水印/分布分析（字符与词熵、TTR、零宽字符、句长统计、二元组及 JS 散度/Jaccard 对比）；`aiforensics data` 增补 `numeric_quantiles` 与 `high_corr_pairs`。

- `ctfkit.py jsrecon <url_or_dir> [--max-js 16] [--out-dir D]`（MCP `web_js_recon`）：纯标准库静态 JS/SPA 1-hop chunk 发现、路由/sourcemap/键名提取（仅记录键名）及分段 Base64 数组 `.join("")`、`atob(...)`、`Buffer.from(...,'base64')` 与高信号 Base64 路由字面量解码。

- `ctfkit.py webrecon <url> [--deep] [--wait-ready N] [--out-dir D] [--no-cache] [--no-finger-db]`（MCP `web_quick_recon`）：纯标准库一跳 HTTP 指纹（保留全部 `Set-Cookie`、Favicon MMH3 哈希与只读 49K 规则组件匹配、`js_sourcemaps`/`js_config_keys`、代理/缓存诊断头 `Via`/`X-Cache`/`Age`/`Vary`/`Cache-Control`/`X-Served-By`/`X-Request-Id` 与 Next.js RSC/HTTP3 头 `X-Nextjs-Cache`/`X-Nextjs-Prerender`/`X-Action-Revalidated`/`Rsc`/`Alt-Svc`/`X-Envoy-Upstream-Service-Time` 被动识别、路径探测禁跟随重定向以捕获 `3xx Location`、死端口早退且失败不入缓存）、双随机路径通配 200 基准校准、32–70 路径并发探测、自动解析 `/robots.txt` 与 `/sitemap.xml` 及同源目录前缀（`robots_paths`/`sitemap_paths`/`observed_dirs`）、`infra_health_warnings` 后端 DNS/DB/网关故障告警、HTML 表单/注释/JS bundle 路由提取与组件识别（300s 本地缓存）；自带 UTF-8 stdio 保护。
- `ctfkit.py finger [url] [--deep-dirs] [--title T] [--header K:V] [--body B] [--favicon-hash H]`（MCP `web_fingerprint`）：在线/离线双模只读组件指纹引擎（复用本地 `<可选 VANGUARD_MITAN_FINGER_DB>` 49,592 条规则 + 16 条 `disabled_anchors` 噪声治理 + 名称脱敏，可选 `--deep-dirs` 核对 `FingerDir.yaml` 38 条只读路径规则）。
- `ctfkit.py audit <src_dir> [--max-files 400] [--no-cve]`（MCP `web_session_audit`）：白盒 SAST + 依赖 SCA（28 扩展名、多框架路由、18 类 Sink/防御标签含 `default_secret`/`subprocess_shell`/`ssrf_ip_check`/`blacklist_filter`、7 类依赖清单 `pom.xml`/`build.gradle`/`package.json`/`composer.json`/`go.mod`/`requirements*.txt`/`pyproject.toml` 解析、只读 `cve.db` 关联提示与 `audit_worklist` 优先级队列）。
- `ctfkit.py session <blob> [--secret S] [--salt SALT] [--kdf-salt KS --kdf-hex KH] [--wordlist W]`（MCP `web_session_audit`）：支持 Flask `itsdangerous`、Django signed cookie（`TimestampSigner`/`Signer`、`.eJ...` zlib 解压、SHA-256/SHA-1、`--salt`）、自定义 `<b64_json>.<b64_sig>` HMAC-SHA256 会话与 KDF 验证（`--kdf-salt`/`--kdf-hex`）。
- `ctfkit.py portscan <host> [--ports P] [--timeout 1.5] [--wait-ready N] [--no-banner]`（MCP `net_port_scan`）：默认 37 个高频服务端口并发 TCP 连通性与快 banner 读取（HTTP 类端口缩短被动等待至 0.2s），非法 `--ports` 返回规范 JSON 错误码 `1`。
- `ctfkit.py cloudcheck <url_or_dir> [--max-files 200]`（MCP `cloud_config_audit`）：只读审计 S3/OSS/MinIO XML、Azure SAS 参数与过期时间、OIDC Discovery，及本地 IAM JSON / MCP 配置（`mcp*.json`/`mcpServers` `0.0.0.0` 或无鉴权 `sse`）/ K8s YAML（含 `ingress-nginx` `*-snippet` 注解、行内与多行块列表 `verbs`/`resources` 及 `secrets` RBAC 检查）/ Dockerfile / Compose / Terraform（敏感值自动脱敏）。
- `ctfkit.py wslrun [--probe | --cmd C | --script F | --stdin] [--stage P] [--workdir W] [--pull-src R --pull-dst L] [--env K=V] [--timeout 60]`（MCP `wsl_safe_run`）：经 stdin 传脚本至 WSL `/tmp/.vg_wsl_*.sh`（自动 CRLF→LF、零引号/变量破坏、内置 `< /dev/null` 与 `timeout`）；`--probe` 探测内核/CPU/内存/`rockyou`/23+ 工具；`--stage` 自动拷入原生 `/tmp/ctf-stage-*` 避开慢 `/mnt/*` 9P 挂载；`--pull-src`/`--pull-dst` 自动回传产物到 Windows。
- `ctfkit.py remote list|probe|exec|upload|download|bg-start|bg-status|bg-list|bg-kill|bench [--node ID|ALIAS] [--os-type linux|windows|auto] [--python]`（MCP **`remote_server_ops`**）：与 `@local/dsh-ctf` 共享 `vanguard-ctf-nodes.enc.json`（AES-256-GCM），`discoverSshConfig` 默认关闭；**支持 Linux（Bash/SSH/SFTP）与 Windows（OpenSSH 9.5 SSH/SFTP 端口 22 默认高速通道 + 可选 WinRM 兜底 + PowerShell + `C:/ctf-work`）双系统远程服务器**。Windows SSH/SFTP 与 WinRM 均支持 `--python` 免引号转义脚本、双路 Xeon 20 物理核 `OMP`/`MKL`/`OPENBLAS`/`NUMEXPR` 默认线程调优、`bg-start`/`bg-status`/`bg-list`/`bg-kill` 后台异步任务（`Win32_Process.Create` 脱离会话）与 `bench` 测速；MCP **`vanguard_mcp.py`** 内置 **`vanguard_worker.py`** 惰性常驻预热池消除 ~200ms 冷启动。
- `lattice_math.py` 扩展至 **32 子命令**：新增 `batch-gcd`（多模数共享素因子乘积树/两两批量分解 + 小素试除）、`mod-sqrt`（Tonelli-Shanks + Hensel 提升 + 复合模数 Rabin/Blum CRT 全部平方根），以及 `dlog-ph`、`stream-xor`、`small-order`、`rsa-pad-root`、`ckks-inspect`。
- **动态本机资源调度（`perf_governor.py`）**：与 `@local/dsh-ctf` 共享 `vanguard-ctf-compute.json`（`perfProfile`: `auto`/`eco`/`balanced`/`turbo`、`autoOffloadRamGb`、`maxLocalWorkers`、`maxConcurrentSolvers`）。`ctfkit.py sysload`（MCP `doctor_arsenal(view="sysload")`）毫秒级采样本机 RAM/压力/推荐并发与卸载标志；`misckit.py`、`reconkit.py`、`ctfkit.py audit` 自动动态缩放线程池，`vanguard_worker.py` 在高内存压力下超出 RSS 阈值时自动回收常驻工作进程。
- MCP 预载：`vanguard_ctf` 已设 `toolLoading: eager`，**28 工具**开箱直调；高难度协调、禁 `Start-Sleep` 与单 `client.py` 纪律见 `references/hard-challenge-playbook.md`。
- 黑板治理扩展：`ctfkit.py case observe`（返回 `continue`/`switch_angle`/`compact_or_review`/`park_and_release_slot`）、`case postmortem`（死路自动合并入 `ruled_out`）、`case handoff`（追加 `handoff_5sec` 五节结构化快照）、`case brief`（生成含已确认事实/死路/时间盒与单模型清上下文破局建议（`fresh_context_challenger_pivot`）的子代理简报）。
- **PowerShell 5.1 / 算力与库避坑**：禁用 `&&`（改 `;` + `$LASTEXITCODE`）及引号外 `< /dev/null`（优先用 `wslrun`，直调 `wsl` 时须放在 `bash -lc '...'` 引号内）；禁用 `>` 写文本（会写入 UTF-16LE BOM，改用 `Out-File -Encoding utf8` 或 Python）；复杂 Python 代码改用 `@' ... '@ | python -` 避免 `python -c` 引号剥离；重算循环改用 MinGW `gcc -O3` 或后台 job；查工具路径用 `ctfkit.py arsenal`/`doctor`；`Camellia` 在 `cryptography` 而非 `pycryptodome`。

## 2. 按任务的工具链

### 2.1 通用「拿到附件」极速链

```powershell
python -I ...\ctfkit.py unpack <archive> --out ctf-work/<cid> [--password P]  # 自动修伪加密/GBK中文名/原生.7z(py7zr)/递归解包+批量分诊+多引擎QR解码
python -I ...\ctfkit.py sysload [--profile auto|eco|balanced|turbo]        # 毫秒级本机内存压力与动态并发/卸载建议
python -I ...\ctfkit.py triage <f> --deep                       # 单文件 magic/SHA-256/熵/嵌入签名/尾部数据
python -I ...\ctfkit.py netprobe <host> <port> --proto auto     # 连通性(/24/代理) + 静默端口主动问候探测
python -I ...\ctfkit.py vnc probe|shot|act <host> <port> ...    # 纯 Python RFB 3.8 认证抓屏与键鼠 DSL
python -I ...\ctfkit.py screen ascii|diff|crop|qr-prep|ocr|info # 无头屏幕分诊、像素差、QR近邻放大解码与离线OCR
python -I ...\ctfkit.py totp "<Base32或otpauth://>" --offsets 0,-1,1,-2,2
# 平台与账本（TOKEN 只走 $env:CTF_TOKEN）：
python -I ...\ctfkit.py ctfd list / ctfd pull --out ctf-work [--no-download] / ctfd submit --challenge-id <id> --flag "<flag>" [--auto-submit --work ctf-work]  # 支持 CTF_TOKEN/CTF_COOKIE（同源鉴权）；submit 默认关闭，须显式 --auto-submit 或 CTF_AUTO_SUBMIT=1
python -I ...\ctfkit.py case set|reject|submit-check --dir ctf-work --id <cid> ...
```
→ 按 magic 分流；原始附件只读，放到独立工作目录再动。

### 2.2 Pwn 工具链

```powershell
checksec --file=chall                      # win-checksec / pwntools
ROPgadget --binary chall --only "pop|ret"   # 或 ropper -f chall --search "pop rdi"
one_gadget libc.so.6                       # 可用时（Kali）
patchelf --set-interpreter ./ld-linux-x86-64.so.2 --replace-needed libc.so.6 ./libc.so.6 ./chall
cyclic 200                                 # 找偏移
```
- 调试：WSL `gdb`（GEF）或 `/opt/pwndbg`；pwntools `gdb.attach(p)`（需 WSL/管道）。
- 常用脚本骨架：`from pwn import *; p=process('./chall') / remote(ip,port); elf=ELF('./chall'); libc=ELF('./libc.so.6'); rop=ROP(elf)`。
- 远程/本地差异：先本地 `checksec` + 真实 libc；远程先用 `p.recvuntil` 探 banner/协议，再换 `remote`。
- 逐类原语：栈溢出→ret2win/ret2libc/ROP/SROP；格式化→`%p` 泄漏→`%n`；堆→leak→tcache/fastbin/unsorted→写 hook/exit_funcs/IO；内核→modprobe_path/core_pattern/cred；QEMU→见 `references/pwn.md` 第 7 节。

### 2.3 Web 工具链

```powershell
curl -i -s -L "http://target/"                  # 原样请求/响应头
python -I -c "import requests as r; print(r.get('http://target/').text[:500])"
sqlmap -r req.txt --batch --level=5 --risk=3 --dbs   # 先手工确认注入点后加速
arjun -u "http://target/api" -m GET             # 参数发现
wafw00f "http://target/"                        # WAF 指纹
flask-unsign --decode --cookie "..."            # Flask session
python -I ...\ctfkit.py jwt "<token>"           # JWT 解码、风险检查与弱密钥验证
playwright --help                               # 浏览器自动化（需已装浏览器）
```
- 先一条正常流量 + 一条错误流量；保存原始请求（cookie/header/body）。
- 源码泄露：`robots.txt`、`sitemap.xml`、`/.git/HEAD`、`/source`、`/api`、JS 注释/sourcemap、备份后缀（`.bak/~/.swp`）、`php://filter`。
- 结合 `references/web.md` 的入口表；SSRF→内网/gopher/云元数据；上传→执行；SSTI→拿 RCE。

### 2.4 Crypto / Misc 工具链

```powershell
python -I ...\ctfkit.py codec "<text>"        # 常见编码链尝试
python -I ...\ctfkit.py xor --file f --brute  # 单字节 XOR 爆破
python -I ...\lattice_math.py lll|cvp|wiener|common-mod|hastad|fermat|crt|bsgs|knapsack|coppersmith|known-factor ...
wsl -d Kali-Linux -- python3 -c "from fpylll import LLL; ..."        # 60+ 维重型格约减
wsl -d Kali-Linux -- python3 /opt/RsaCtfTool/RsaCtfTool.py --help   # RSA 自动攻击（先 --help）
```
- 国密/格/PQC：Windows 侧使用 `gmpy2` 加速的 **`lattice_math.py`**（精确分数 LLL、Babai CVP、Wiener、Coppersmith、背包），高维格可直接用 WSL `fpylll`（已装 `0.6.4`）。
- 看到 `e=2/3`、nonce 复用/偏差、RSA hint、PRNG 输出→按 `references/crypto-misc.md` 的对症路线。
- 自定义编码/密码：先逆算法（常是可逆轮函数），再回代验证，参考 `vmshare`/`rasnd` 案例。

### 2.5 Reverse 工具链

```powershell
python -I ...\ctfkit.py bininfo chall                               # 保护项/高熵节/LOAD slack/敏感导入/AES·SM4·TEA·SHA常量
python -I ...\ctfkit.py decompile chall --out-dir ctf-work/<cid>    # 无头 IDA 9.2 Hex-Rays F5 导出 C 伪代码+字符串交叉引用
strings -n 6 chall | Select-Object -First 40
objdump -d -M intel chall  /  readelf -h -S -r -d chall
# WSL:  wsl -d Kali-Linux -- bash -lc 'r2 -A -q -c "aaa; afl; pdf @ main" <f>'
```
- 动态：WSL `gdb`（GEF/pwndbg）、`gdb-multiarch`、`qemu-system-x86_64`、`strace`/`ltrace`（已装）；`qiling`/`unicorn` 模拟片段；`angr` 符号执行。
- 加壳：WSL 已装 `upx -d`；自解密壳在 OEP 断点后用 GDB `dump binary memory out.bin 0xstart 0xend`。
- Python 字节码：`uncompyle6` / `decompyle3`；pycdc（Kali `/opt/pycdc`）；PyInstaller：`pyi-archive_viewer`。
- APK：`apktool d`、`jadx-gui`、`androguard`、`apkid`、`frida`/`objection`（需设备/模拟器实测）。
- .NET：`dnSpy.Console.exe`（无头 CLI 反编译，路径见 `ctfkit.py arsenal`）+ `dnfile`。
- 固件：`binwalk -e`、`/opt/firmware-mod-kit`、`vmlinux-to-elf`。

### 2.6 隐写 / 取证 / 流量

```powershell
python -I ...\ctfkit.py stego img.png --deep
wsl -d Kali-Linux -- bash -lc 'exiftool f; zsteg -a f; binwalk -e f; steghide info f'
tshark -r cap.pcapng -q -z io,phs          # 协议分层
capinfos cap.pcapng                          # 基本信息
tshark -r cap.pcapng -Y "http.request" -T fields -e http.host -e http.request.uri
```
- 音频：`ffmpeg -i a.mp3 -lavfi showspectrumpic=s=1024x512:legend=1 spec.png`、`sox a.wav -n spectrogram`。
- 内存/Windows 取证：WSL **`vol -f mem.raw windows.pslist`** / `linux.pslist`（Volatility 3 2.28.2 已装），`evtx_dump`（python-evtx）、`regipy-dump`、`pypykatz`、`minidump`。
- 文档/PDF/压缩：`exiftool`、`binwalk`、`foremost`、`7z`、Python `zipfile`/`pdfplumber`/`pymupdf`。
- 二维码：`zxingcpp`（主引擎，抗反色/旋转/模糊）/ `pyzbar` / `qrcode` / WSL `zbarimg`；OCR：`rapidocr-onnxruntime` / `ddddocr` / `easyocr`（`ctfkit.py screen ocr`，无 tesseract）。

### 2.7 AI / 模型类

```powershell
python -I ...\ctfkit.py tokens --tok tokenizer.json --ids 123,45,...
python -I -c "from transformers import AutoTokenizer; ..."
python -I -c "import torch, safetensors; ..."
```
- 权重读取优先 `safetensors` / `torch.load(weights_only=True)`（仅在可信/自备模型）。
- 对抗样本：`torchattacks`、`torchvision`（若有 torch）；黑盒→API 请求脚本。
- LLM 系统：`openai`/`anthropic`/`httpx` 写探测脚本；`garak` 可做扫描参考。
- tokenizer 解码已内建 `ctfkit.py tokens`。

## 3. 跨侧调用与避坑

1. **PowerShell 5.1 没有 `&&`**：用 `;` 或 `if ($?) {...}`；`$LASTEXITCODE` 检查退出码。
2. **`wsl -d Kali-Linux -- bash -lc '...'`**：内层别写 `$var`（wsl 会把 `$` 吃掉变空）；复杂或多行脚本首选 PowerShell stdin 管道 `@' ... '@ | wsl -d Kali-Linux -- bash`（零转义坑），或写到 `D:\...\x.sh` 再执行 `bash /mnt/d/.../x.sh`。
3. **WSL 原生高速 I/O**：**不要在 `/mnt/d/` 或 `/mnt/e/` 上直接跑重 I/O**（`binwalk -e`、大项目编译、海量小文件解包、符号执行）；先 `cp /mnt/.../file /tmp/ctf-<cid>/` 在 WSL 原生文件系统执行，完事只把产物拷回。也不要让 WSL root 直接写 `\\wsl$`。
4. **`python -m pip`** 会因 venv 里残留的 invalid-dist 打印警告（可忽略）；不要因此以为命令失败。
5. **没有本地 ollama**（命令在但服务未启），不要 `ollama list/run` 会卡住。
6. **没有 SageMath**：`sagemath_env` 是空壳；`import sage` 必失败。
7. **格与代数加速**：首选本机 `lattice_math.py`（`gmpy2` 精确算术）或 WSL `fpylll`（已装 `0.6.4`），不要硬写脆弱的浮点 LLL。
8. **`strings`/`objdump`/`readelf` 在 Windows 有 MinGW 版**，但 `file`、`binwalk`、`zsteg`、`exiftool`、`vol`、`upx`、`zbarimg`、`foremost`、`qemu-system-x86_64`、`gdb-multiarch`、`strace`/`ltrace` 走 WSL。
9. **大文件/长计算**：放后台 job + `job_output` 收；不要在单个工具调用里死等。
10. 多进程/大量并发：用 `subagent` 并行不同假设，并用 `ctfkit.py case` 账本防重做/防重复错交。

## 4. 赛前可选扩展参考（WSL 五件套已补齐，仅余重型 SageMath 容器可选）

WSL Kali 的 `qemu-system-x86_64`、`gdb-multiarch`、`strace`、`ltrace`、`python3-fpylll` 已全部安装并验证就绪。若仍需完整 SageMath（如多变量配对/特殊代数曲线），可在启动 Docker Desktop 后拉取官方镜像：

```bash
docker pull sagemath/sagemath:latest
```
