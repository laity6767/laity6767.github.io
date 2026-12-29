# 静默端口、远程桌面（VNC/RFB）、屏幕取证与三态分诊

> 参考卡，不是流程：按题目证据取舍，可跳读，也可只取其中一段。

融合自对 `CTF-BTFly 3.0` 公开脚本与路由纪律的分析与本机实测重构。覆盖**静默 TCP 端口主动问候、纯 Python RFB/VNC 3.8 交互、无显示器屏幕分诊/QR/OCR/TOTP、`misc` 元信号二阶分诊、三态证据门闩与 Pwn 缓解决策矩阵**。

---

## 1. 静默 TCP 端口探测与连通性判定（别把活服务当死端口）

不少协议在建立 TCP 连接后**不会先发 banner**，而是等待客户端先开口。`nc`、`curl` 或 `nmap -sV` 常常误判成“无服务/超时”，直接导致漏题。

### 1.1 先跑一键双阶段探测（`ctfkit.py netprobe`）
```powershell
python -I <DSH_HOME>/local-bundles/dsh-guosai-preset\tools\ctfkit.py netprobe <host> <port> --proto auto --timeout 3
python -I <DSH_HOME>/local-bundles/dsh-guosai-preset\tools\ctfkit.py netprobe <host> <port> --proto rfb,redis,smtp
```
- **阶段一（连通性）**：输出本机出站 IPv4、代理环境变量、目标是否同 `/24` 网段与 TCP 判定（`listening` / `port_closed` / `off_subnet_dead_end` / `filtered`）。如果是跨网段不可达（`off_subnet_dead_end`），立即停止盲扫并向用户确认地址/VPN。
- **阶段二（主动问候表）**：

| 协议 | 客户端先发 | 典型响应特征 |
|---|---|---|
| RFB / VNC | `RFB 003.008\n` | `RFB 003.008\n` + 安全类型列表 |
| HTTP | `GET / HTTP/1.0\r\nHost: probe\r\n\r\n` | `HTTP/1.x ...` |
| SMTP | `EHLO probe\r\n` | `220 ...` / `250 ...` |
| POP3 / IMAP | `CAPA\r\n` / `a1 CAPABILITY\r\n` | `+OK ...` / `* CAPABILITY ...` |
| Redis | `PING\r\n` | `+PONG` |
| Memcached | `version\r\n` | `VERSION x.y.z` |
| FTP / SSH / MySQL / Telnet | *(被动等待服务端)* | `220` / `SSH-` / `len>=5 && b[4]==0x0a` / `0xff` |

---

## 2. 无头 VNC / RFB 3.8 交互与像素差校验

当单端口返回 `RFB 003.008` 时，直接调用 `ctfkit.py vnc`（无需 `vncdotool`）：

```powershell
# 1) 无认证探针（查看安全类型：1=None, 2=VNC Auth）
python -I ...\ctfkit.py vnc probe <host> <port>

# 2) 抓取 32bpp Raw 帧缓冲为 PNG（可带 --crop x,y,w,h）
python -I ...\ctfkit.py vnc shot <host> <port> --password "<pw>" --out before.png

# 3) 键鼠交互 DSL 并保存操作后截图
python -I ...\ctfkit.py vnc act <host> <port> --password "<pw>" --actions "click:120,120;wait:0.3;paste:id;key:Return" --out after.png
```

### 2.1 RFB 高频暗坑
1. **VNC Auth（type 2）的 DES 密钥位反转**：协议规定将密码截断/补零至 **8 字节**，且**每个字节必须按比特位反转**（`int(f"{b:08b}"[::-1], 2)`），再做 16 字节 challenge 的 ECB 加密。漏掉位反转或超过 8 字节不截断会导致“密码明明对却一直认证失败”。`ctfkit.py vnc` 已内置处理。
2. **控制键用 X11 keysym，不是 ASCII**：`Return=0xFF0D`、`BackSpace=0xFF08`、`Tab=0xFF09`、`Escape=0xFF1B`、方向键 `0xFF51–0xFF54`、`Control_L=0xFFE3`、`Shift_L=0xFFE1`、`Alt_L=0xFFE9`。组合键必须发四条消息（按下修饰键 → 按下主键 → 松开主键 → 松开修饰键）。
3. **长命令优先用 `paste:`（`ClientCutText` 类型 6）**，减少逐字符丢帧；若目标未实现剪贴板同步，再退回短命令 `type:`。
4. **验证界面是否响应只信像素差，不信 OCR 文本**：OCR 可能返回上一帧残留文本或噪声；每次点击/输入前后务必对比：
   ```powershell
   python -I ...\ctfkit.py screen diff before.png after.png --threshold 0.1
   ```
   `diff` 过滤了 16 灰阶以下的压缩/抗锯齿微噪声，`changed: true` 才是 UI 实际变化的可靠证据。
5. **无眼睛先画 ASCII 布局图**：
   ```powershell
   python -I ...\ctfkit.py screen ascii before.png --cols 90
   ```

---

## 3. Kiosk 屏幕二维码、`otpauth://` TOTP 与提权面

常见 IoT/自助终端/数字标牌题链路：截屏 → 裁出绑定二维码 → 解出 `otpauth://` 秘钥 → 扫时间偏移拿 TOTP → 登录桌面 → 查本地提权边界。

```powershell
# 1) 裁出小图标/二维码区域（NEAREST 近邻放大保留锐利黑白边缘，勿用双三次糊边）
python -I ...\ctfkit.py screen crop screen.png --box 40,40,120,120 --scale 4 --nearest --out qr_crop.png

# 2) 二值化 + 紧裁（自动识别深底反色二维码）+ 白边静区 + zxingcpp 多引擎解码
python -I ...\ctfkit.py screen qr-prep qr_crop.png --scale 4 --out qr_ready.png

# 3) 直接解析 otpauth:// URI（或裸 Base32），扫容器时钟偏差偏移量
python -I ...\ctfkit.py totp "otpauth://totp/Kiosk:admin?secret=JBSWY3DPEHPK3PXP&digits=6&period=30" --offsets 0,-1,1,-2,2

# 4) 离线 OCR（rapidocr_onnxruntime 主引擎 -> ddddocr -> pytesseract）
python -I ...\ctfkit.py screen ocr screen.png --conf 0.5
```

- **解码经验**：`zxingcpp 3.0.0` 原生抗反色、90°/180°/270° 旋转与轻度模糊；最常见的失败原因是**短边分辨率低于约 50 px**，先用 `--nearest` 近邻放大即可。
- **进入远程桌面后的三项快查（设备/Kiosk 提权边界）**：
  1. 是否存在**桌面用户可写、但被 root 守护进程加载的插件/组件目录**（如 `/var/lib/*/components/user`、`/opt/*/components/user`），且加载器对用户覆盖路径跳过了签名校验；
  2. 系统 D-Bus 上是否有**无鉴权/无 polkit 保护的 `ReloadComponents` / `ApplyConfig` / `RestartService` 方法**（`gdbus introspect --system --dest <name> --object-path <path>`）；
  3. 状态查询接口是否直接泄漏组件清单、绝对路径与覆盖目录。

---

## 4. `misc` 元信号二阶分诊与三态证据门闩

1. **`misc` 当作「真实类别被隐藏」的二阶信号**：拿到压缩包、图片、无扩展名文件或混合描述时，先跑 `ctfkit.py unpack`（含原生 `.7z` 与 `--password`） / `triage` 看真实 magic 与嵌入头，再按 `ELF/PE/PCAP/HTTP/密码参数` 路由到主域；避免直接扎进长尾隐写枚举，也避免一上来六类并行乱试。多层编码优先 `ctfkit.py codec --max-depth 3`（自动尝试 Base58 与递归解包链路），高负载下先看 `ctfkit.py sysload` 决定本机并发或卸载至远程节点。
2. **三态证据标签（让“看到”与“确认”分离）**：
   - **`confirmed`**：有可复现命令 + 退出码 + 逐字输出摘录（≤4000 字符）→ 可写入最终答案 / 报告漏洞。
   - **`potential`**：仅单条迹象或未复现推测 → 只能标为“待验证线索”，不能当已确认漏洞或有效 Flag。
   - **`rejected`**：已测试并可证伪 → 写明为何排除，防止同一假设反复兜圈。
3. **防误报清单**：
   - HTTP `200`、301 跳转、页面标题差异、报错回显本身**不等于漏洞**；需要可控输入产生可复现安全边界突破。
   - 扫描器或 `curl` 命中 `.env`（`APP_KEY`/`DB_PASSWORD`）、`.git/`、备份源码或调试页时，**把命中当成跳板指针**：立即拉取响应体、提取凭据或源码并重放验证，不要停在“发现信息泄露”。
   - 面对高噪音 Web 字典扫描前，先查响应头、HTML/JS、`/robots.txt`、`/.well-known/` 与 `/sitemap.xml`，仅做有界定向探测。

---

## 5. Pwn 缓解决策矩阵与 PyInstaller 快拆提示

运行 `ctfkit.py bininfo <binary>` 时会自动输出 `pwn_hints` 与 `pyinstaller_detected`；下表用于快速定方向：

| 保护项状态 | 首选策略 |
|---|---|
| `PIE: False` | 代码段/PLT/GOT 地址固定，直接定位 gadget 与函数地址 |
| `RELRO: None / Partial` | GOT 可写，优先考虑 GOT overwrite |
| `RELRO: Full` | GOT 只读，转向返回地址、`FSOP`（House of Apple 2）、`exit_funcs` 或（glibc < 2.34）`__free_hook` |
| `NX: True` | 栈不可执行，走 `ROP` / `ret2libc` / `SROP` / `ORW` |
| `NX: False` | 可在栈或 RWX 段直接放 shellcode |
| `Canary: True` | 先通过格式串/未初始化读泄漏 canary，或转打堆利用；forking 服务可逐字节爆破 |

- **PyInstaller / `.pyc` 逆向（零 `pip install`）**：当 `bininfo` 报告 `pyinstaller_detected: true`（存在 `MEI\x0c\x0b\x0a\x0b\x0e` 魔数）时，直接利用 Windows venv 已装的 `pefile`、`pyi-archive_viewer`（或标准库 `marshal` + `dis`）以及 WSL `/opt/pycdc` 解包与反编译，不要先跑全局 `pip install`。

---

## 6. 远程 Windows 算力节点（`Win-Server-162` / OpenSSH 9.5 SFTP 端口 22）3 层性能协同指南

**已实测 3 层硬件拓扑**：
- **本机（Tier 1）**：Intel i7-13650HX（14C/20T 高单核时钟）、39.7 GB RAM（空闲约 5 GB，内存偏紧）、RTX 4060 Laptop 8 GB；已对 `png` 2D CRC 枚举（12 线程）、`zipkit --crack`（8 线程内存读）、`audit` 多文件扫描（8 线程）启用多核加速，且 `vanguard_mcp.py` 内置 `vanguard_worker.py` 常驻预热池（跳过 ~200 ms 冷启动）。
- **WSL-Kali（Tier 2）**：20 逻辑线程 / 19.8 GB RAM（约 14.4 GB 可用）；负责 Linux ELF/Pwn（`gdb`/`pwndbg`/`patchelf`/`qemu`）、`fpylll`、`vol`、`zsteg`/`stegseek` 等原生工具。
- **`Win-Server-162`（Tier 3）**：双路 Xeon Silver 4210R（**20 物理核 / 40 逻辑线程**）、**255.7 GB RAM（211.3 GB 空闲）**、**21 TB RAID**、LAN RTT 3.5 ms；已启用内置 **OpenSSH 9.5 / SFTP 端口 22**（`authType: "password"`，`osType: "windows"`，WinRM 5985 仅作兼容备用），实测 SFTP 上传 >11 MB/s、下载 >6 MB/s，并自动注入 20 核 `OMP`/`MKL`/`OPENBLAS`/`NUMEXPR` 默认线程调优。

1. **先探测与测速**（自动扫描磁盘、`tool_paths` 与 26 个 Python 包）：
   ```powershell
   python -I ...\ctfkit.py remote probe --node Win-Server-162
   python -I ...\ctfkit.py remote bench --node Win-Server-162 --size-kb 512
   ```
2. **多行 Python 脚本免引号转义执行（推荐）**：
   ```powershell
   @'
   import numpy, z3
   print("numpy", numpy.__version__, "z3", z3.get_version_string())
   '@ | python -I ...\ctfkit.py remote exec --node Win-Server-162 --python --stdin --timeout 120
   ```
   MCP 调用直接传 `{"action": "exec", "node": "Win-Server-162", "os_type": "windows", "python": true, "cmd": "..."}`（支持 `stage` / `pull_src` / `pull_dst`）。
3. **长耗时 40 线程后台异步任务（不阻塞本机解题！）**：
   ```powershell
   python -I ...\ctfkit.py remote bg-start --node Win-Server-162 --python --cmd "import os; print(os.cpu_count())"
   python -I ...\ctfkit.py remote bg-status --node Win-Server-162 --job-id <job_id>
   python -I ...\ctfkit.py remote bg-list   --node Win-Server-162
   python -I ...\ctfkit.py remote bg-kill   --node Win-Server-162 --job-id <job_id>
   ```
   MCP `remote_server_ops` 同步支持 `action: "bg_start" | "bg_status" | "bg_list" | "bg_kill" | "bench"`。
4. **六大方向分流建议**：
   - **Reverse / Mobile**：`.NET` 交 `dnSpy.Console.exe` 无头反编译；APK 交 `jadx.cmd` 批量反编译；复杂 PE 配合 `bininfo`（CLR/TLS/Overlay/VEH 提示）与 `x64dbg`/`frida`。
   - **Crypto / Misc**：大整数分解交 `yafu.cmd`；多核 `gmpy2`/`z3`、`hashcat` 与 `tshark` 流量切片卸载至 40 线程节点。
   - **AI / Pwn**：高内存 `angr` 符号执行、`torch`/`onnxruntime`/`transformers` 模型分析与多核求解卸载至 211 GB 空闲 RAM 节点。
   - **安全与门控**：凭据由 AES-256-GCM 密库托管并自动脱敏；关闭 `remoteExecEnabled` 即硬性阻断远端调用；`discoverSshConfig` 默认关闭。
