# MISC 杂项与电子取证王者手册（9 域全链路 + `misckit` 自动化 + `vanguard_ctf` MCP）

> 参考卡，不是流程：按题目证据取舍，可跳读，也可只取其中一段。

本页汇总 `ctfkit.py` 内置 **7 大 MISC 专武模块**（底层 [misckit.py](file:///<DSH_HOME>/local-bundles/dsh-guosai-preset/tools/misckit.py)）、原生按需 **`vanguard_ctf` MCP 工具**，以及本机已接通的 Windows `<可选外部工具目录>` + WSL `Kali-Linux` 全套杂项武器链。遇到 `misc` 题先跑 `triage`/`unpack` 定真型，再直奔对应专武，告别重复手搓脚手架。

---

## 1. 图片深度隐写与结构修复（`ctfkit.py png` / `imgdeep`）

### 1.1 PNG 块结构、`\r\n` 修复、APNG 与 IHDR 宽高 CRC32 自动爆破
```powershell
$CK = "<DSH_HOME>/local-bundles/dsh-guosai-preset\tools\ctfkit.py"
python -I $CK png chall.png --fix-crc --out fixed.png --max-dim 4096
python -I $CK png valid_crc_short.png --fix-height-from-idat --out fixed_h.png
python -I $CK png chall.png --dump-idat raw_idat.bin --extract-apng apng_frames/
```
- **覆盖点**：
  - 自动检测并修复 FTP/文本传输引起的 `0x0d0a`（`89 50 4e 47 0d 0d 0a`）签名破坏；
  - 遍历所有块并标注坏 CRC、非标准自定义辅助块与 **`PLTE` 重复调色板色数**（调色板隐写信号）；
  - 提取 `tEXt`、`zTXt`（自动 `zlib` 解压）、`iTXt`；计算 `IEND` 尾部附加字节与 `IDAT` 精确行步长/超额解压字节（`unused_zlib_tail_bytes`）；
  - **三阶段 IHDR 宽高 CRC32 爆破**：先扫 `height`（<3 ms）→ 再扫 `width`（<3 ms）→ 最后用部分 CRC 预计算做 2D 扫描（`<=2500×2500`）；
  - **合法 CRC 截断高度恢复（`--fix-height-from-idat`）**：若出题人改小高度并重算了 IHDR CRC32，自动按 `len(decomp) // row_stride` 推出真实高度（`inferred_height_from_idat`），修补高度并重算写入正确 IHDR CRC32；
  - 支持 APNG `acTL`/`fcTL`/`fdAT` 帧延时解析与独立帧重建。

### 1.2 位平面、通道 XOR、2D FFT、单/双图盲水印、GIF/APNG 延时、JPEG DQT、BMP 间隙与 `0/1` QR 重建
```powershell
python -I $CK imgdeep chall.png --planes --fft --out-dir out_img/
python -I $CK imgdeep wm.png --bwm --orig orig.png --wm-shape 64,64 --out-dir out_bwm/
python -I $CK imgdeep wm.png --bwm --wm-len 128            # 单图 blind_watermark 文本水印提取
python -I $CK imgdeep anim.gif --frames --out-dir out_gif/
python -I $CK imgdeep photo.jpg --jpeg
python -I $CK imgdeep photo.bmp --planes                   # 自动检出 BMP bfOffBits 隐藏间隙与尾附
python -I $CK imgdeep --qr-matrix matrix.txt --out-dir out_qr/
python -I $CK imgdeep --rgb-pixels pixels.txt --out-dir out_qr/          # (R,G,B) 元组重构方形图/QR
python -I $CK imgdeep --qr-dir qr_frags/                                 # 批量补 50px 白边+反色重试+首尾 hex
python -I $CK imgdeep scrambled.png --arnold auto --out-dir out_arn/     # 逆 Arnold 猫脸变换（auto TV 寻步或 a,b,iters）
python -I $CK imgdeep --xy-coords coords.txt --out-dir out_xy/           # (x,y) 散点与位图 QR 解码
python -I $CK imgdeep a.png --xor-with b.png --out-dir out_xor/          # 双图 XOR/差分合成 + QR 解码
python -I $CK imgdeep --tupper k.txt --out-dir out_tup/                  # 17×106 图珀自指公式位图还原
python -I $CK imgdeep short.jpg --fix-jpg-height 600 --out fixed.jpg     # 修补 JPEG SOF0/SOF2 高度字段
```
- **位平面与通道合成**：批量导出 `R/G/B/A` × `bit 0..7` 位平面 PNG 以及 StegSolve 风格 `xor_RG.png`、`xor_RB.png`、`xor_GB.png`；同时扫描 `big`/`little` 双位序的 `rowmajor`/`colmajor`/`bottomup` 与交错 `RGB`/`RGBA` LSB 比特流。
- **Arnold 置乱、双图 XOR、坐标点与图珀公式**：`--arnold auto` 基于总变差（TV）在 `1..60` 步内寻优，或传 `a,b,iters` 精确逆映射；`--xy-coords` 同时导出散点与二值位图并扫 QR；`--xor-with` 自动对齐并合成双图 XOR/AbsDiff；`--tupper` 解析大整数 `k`（或文件路径）渲染 17×106 自指位图（4× NEAREST）；`--fix-jpg-height` 直接改写 `SOF0`/`SOF2` 高度。
- **RGB 元组重构与批量碎裂二维码**：`--rgb-pixels` 解析 `(R,G,B)` 或 `R,G,B` 文本（支持 `--dims W,H` 覆盖）还原图片并自动扫 QR；`--qr-dir` 批量给碎片补 50px 白边、双极性解码并输出首尾 4 字节 hex 辅助拼回原始 PNG/ZIP。遇到彩色图标矩阵码或曲线置乱时，优先检查 **Cimbar** 解码器与 **Gilbert（小番茄）** 图像置乱还原。
- **频域盲水印**：单图自动生成 2D FFT 对数幅值谱 `fft_spectrum.png`（及 RGB 分通道）；双图输出 FFT 频域差分并支持 `--wm-shape H,W` 提取水印图；`--wm-len <bits>` 支持免原图文本盲水印提取。
- **BMP 间隙与尾附检查**：自动比对 `bfOffBits` 与 `14+biSize+palette` 计算隐藏间隙及像素尾附字节。
- **GIF/WebP/TIFF 帧分析**：提取帧并输出 `durations_ms`；若延时只有两种取值，自动按 `0/1` 与 `1/0` 双极性解码隐藏二进制文本，并合成 `composite_xor.png`、`composite_diff.png` 与 **`composite_strip.png`（水平拼条）**。
- **JPEG 专项**：逐段解析 `APP0..15`、`COM`、`DQT`、`DHT`、`SOF0/2`、`EOI` 尾附数据，并标记非标准 `DQT` 表（F5/OutGuess 信号）。针对 JPEG 密码隐写，WSL 已装 **`stegseek`**（极速 `rockyou.txt` 爆破 `steghide`）与 `steghide`。
- **`0/1` 矩阵重建 QR**：自动识别 `0/1`、`#/.`、`█/ ` 与平铺 $N^2$ 字符串，补齐 4 模块静区并 8 倍放大输出 `qr_rebuilt.png`，立即用 `zxingcpp` 双极性解码。

---

## 2. 压缩包攻击：伪加密、O(1) CRC32 代数逆推、明文攻击与字典爆破（`ctfkit.py zipkit`）

```powershell
# 审计头部/注释/间隙/尾部/伪加密/ZipCrypto+Store 明文攻击漏洞
python -I $CK zipkit chall.zip

# 1–6 字节小文件 CRC32 秒解（4 字节 O(1) 代数逆推，5/6 字节前缀+逆推）+ 自动拼接预览
python -I $CK zipkit chall.zip --crc-brute --max-len 6 --charset printable

# 弱口令爆破（支持 AES 与 ZipCrypto；默认串联 ARTEX top_100 + 渊龙 6000 字典；或 --numeric 4/6）
python -I $CK zipkit chall.zip --crack --numeric 6
python -I $CK zipkit chall.zip --crack --wordlist "<可选外部工具目录>\...\400W常用密码(整理).txt"

# RAR4 伪加密修复（清除 0x0004 并重算 RAR4 块 CRC16）与最多 100 层嵌套 ZIP 自动剥皮
python -I $CK zipkit fake.rar --fix-rar --out fixed.rar
python -I $CK zipkit nested.zip --nested-out out_nested/
```
- **核心亮点**：
  - 精确区分 `encrypted`、`pseudo_encrypted`（本地头与中心目录加密位不一致）、`aes_encrypted` 与 **`kpa_vulnerable`**（`ZipCrypto + STORE`）；命中 KPA 时自动提示已知文件头十六进制（如 PNG `89504e470d0a1a0a0000000d49484452`）与 `bkcrack` 命令。
  - **4 字节 CRC32 代数逆推**：基于反射表 `0xEDB88320` 直接反推 4 字节明文（<0.01 ms）；5 字节仅枚举 1 字节前缀 + 逆推，6 字节枚举 2 字节前缀 + 逆推，比盲目暴力快数个数量级。
  - 自动检测 ZIP 总注释、条目注释、条目间隙非零隐藏字节与 `EOCD` 尾部数据。
  - **补充工具**：WSL 已解压 **134 MB `/usr/share/wordlists/rockyou.txt`**、`fcrackzip`、`zip2john`/`rar2john`/`7z2john`/`pdf2john`/`keepass2john` + `john`/`hashcat`；`<可选外部工具目录>` 提供 `ZipCenOp.jar`、`crc32.py` 与 400W/6000 中文密码字典。

---

## 3. 流量分析与 WebShell / C2 解密（`ctfkit.py pcap`）

```powershell
python -I $CK pcap capture.pcapng                                       # 协议层级与线索探测
python -I $CK pcap usb.pcapng --usb-kbd                                  # USB HID 键盘还原（含 Shift/Caps/BS）
python -I $CK pcap mouse.pcapng --usb-mouse --out-dir out_pcap/          # 4 面板鼠标轨迹图（Y 轴屏幕反转）
python -I $CK pcap exfil.pcapng --icmp --dns                             # ICMP 载荷与 DNS 隧道拼接解码
python -I $CK pcap tls.pcapng --http --tls-keylog ssl.log --out-dir out/ # TLS 解密 + 导出 HTTP 对象
python -I $CK pcap raw.pcapng --streams --out-dir out_streams/           # TCP/UDP 流重组 + flag/magic 雕刻
python -I $CK pcap blind.pcap --sqli-blind                               # HTTP 配对 + 布尔长度/时间盲注还原
python -I $CK pcap ttl.pcap --ttl                                        # IPv4 TTL 高 2 位桶 / 双值二进制还原
python -I $CK pcap ws.pcapng --webshell --key "<custom_key>"             # 冰蝎/哥斯拉/蚁剑识别与解密（含响应+gzip）
```
- **流重组与 WebShell / C2 识别解密**：
  - **TCP/UDP 流重组（`--streams`）**：原生兼容 `.pcap` 与 `.pcapng`（`dpkt` 回退），按 `seq` 去重重组并扫描 flag、凭据关键词及内嵌魔数（PNG/ZIP/PDF/GZIP/ELF），支持落盘至 `out_streams/streams/`；
  - **冰蝎 (Behinder v3/v4)**：自动用默认密钥 `e45e329feb5d925b`（及 `--key` 原文/MD5 前 16 位）尝试 `AES-128-ECB`/`AES-128-CBC` 解密并自动 `gzip` 解压（覆盖请求与 HTTP 响应）；
  - **蚁剑 (AntSword)**：识别 `@ini_set`、`base64_decode` 并提取解码 Base64 命令块；
  - **哥斯拉 (Godzilla)**：支持 16 位 hex 前后缀包裹、`pass=<b64>` 及裸 Base64，自动尝试 `AES-128-ECB/CBC` 与 **`PHP_XOR_BASE64` + `gzip` 解压**（含默认键 `key`/`xc`/`rebeyond` 及自定义 `--key`）；
  - **Cobalt Strike HTTP C2**：直接调用本地 `<可选外部工具目录>\CTF-NetA-V2.9.3\plugins\cs\cshttpdecrypt.exe`。
- **PCAP 修复与专有协议**：
  - 损坏流量包先用 `<可选外部工具目录>\CTF-NetA-V2.9.3\plugins\pcapfix\pcapfix.exe` 修复；Windows `.etl` 日志用 `etl2pcapng.exe` 转标准 `.pcapng`；
  - Wi-Fi WPA/WEP 抓包用 `<可选外部工具目录>\CTF-NetA-V2.9.3\plugins\aircrack-ng\{aircrack-ng.exe,airdecap-ng.exe}`；
  - 鼠标 6/8 字节 HID 报告若 8-bit 移动全零，自动回退 16-bit `<hh` 解码（电竞鼠标报告）。

---

## 4. 音频隐写与 RF 信号（`ctfkit.py audio`）

```powershell
python -I $CK audio chal.wav --spectrogram --dtmf --morse --lsb --stereo-diff --reverse --out-dir out_aud/
python -I $CK audio chal.mp3 --spectrogram --out-dir out_aud/   # 自动读取 mutagen 标签并经 ffmpeg 转临时 WAV
python -I $CK audio chal.mp3 --mp3-bits                         # 纯帧头提取 private/copyright/original 比特（跳过 ffmpeg）
python -I $CK audio chal.wav --wave-bin --cepstrum              # 10ms RMS 波形二进制 + 实倒谱回声延迟 Top-5 峰（0.5-40ms）
```
- **频谱图**：`scipy.signal.spectrogram` + `matplotlib` 无头 `Agg` 输出高清频谱 PNG，直接查看隐藏文字/图形/二维码。
- **DTMF 按键音**：40 ms 加窗 Goertzel 算法（20 ms 步长，twist/SNR 校验与防抖），输出数字串及自动 Hex→ASCII 候选。
- **莫尔斯电码**：10 ms RMS 包络自适应双峰阈值分割，自动聚类点/划与字间隔，完整译出国际莫尔斯文本。
- **WAV RIFF 块、24-bit PCM 与 LSB / 立体声差 / 倒放**：原生支持 8/16/**24**/32-bit PCM；自动遍历 `LIST`/`INFO`/`JUNK`/自定义块与 **`RIFF` 尾附字节**；`--lsb` 同时扫 `big`/`little` 双位序 × bit 0/1；导出 `stereo_diff.wav` 与 `reversed.wav` 时自动归一化防 24/32-bit 削波。
- **进阶无线/RF 工具**：WSL 已装 **`multimon-ng`**（AFSK/POCSAG/DTMF/ZVEI）、**`minimodem`**（FSK/RTTY/Bell 202）、`sox`、`ffmpeg`；Windows `<可选外部工具目录>` 已接入 `sox.exe`、`flac.exe`、`DeepSound.exe`。

---

## 5. 文本隐写、全家族编码与奇异密码（`ctfkit.py textsteg`）

```powershell
python -I $CK textsteg --file msg.txt --mode auto --password "<snow_pw>"
python -I $CK textsteg "<nested_encoded_text>" --mode chain
python -I $CK textsteg --file b64lines.txt --mode b64steg
python -I $CK textsteg --file b32lines.txt --mode b32steg
python -I $CK textsteg "<custom_b64>" --alphabet "<64_unique_chars>"    # 乱序 64 字符自定义 Base64 表
python -I $CK textsteg --file ttls.txt --mode ttl                        # TTL 序列解码（62-64/126-128/190-192/253-255）
python -I $CK textsteg "-.-. - ..-." --mode esoteric        # 支持 `-` 开头摩斯/文本自动归一化
```
- **零宽字符隐写（`zw`）**：扫描 `\u200b`–`\u2064`/`\ufeff`/`\u180e`/`\u00ad` 与 **Unicode Tag 块（`U+E0000..U+E007F`）**，支持 2 符双极性（7/8 bit）、**3 符分隔符二进制**与 **4 符四进制（出现序/排序序/反序）**。
- **Base64 / Base32 填充隐写（`b64steg` / `b32steg`）**：Base64 抽 `=`（2 bit）/`==`（4 bit）；Base32 抽 `=`（3 bit）/`===`（1 bit）/`====`（4 bit）/`======`（2 bit），MSB 拼接还原字节。
- **SNOW 行尾空白隐写（`snow`）**：双极性解析空格/Tab 序列，并自动调用本机已编译的 **`<DSH_HOME>/offline-corpus\bin\snow.exe -C`**（WSL 同步已装 `/usr/local/bin/snow`）。
- **全家族编码与奇异解码（`esoteric`/`cipher`/`ttl`）**：`Base16/32/36/45/58/62/64/64url/85/Ascii85/91/92/100(emoji)`、`--alphabet` 自定义 Base64、**`XXencode`**、`Uuencode`、`Quoted-Printable`、`HTML/URL`、**Unicode 转义（`%uXXXX`/`\uXXXX`/`\u{XXXX}`/`U+XXXX`）**、**TTL 数值序列（`--mode ttl` 与自动探测）**、二进制/十进制/十六进制、**元素周期表原子序数（`1..118` → 元素符号）**、**云影密码（`01248`）**、**敲击码 Tap Code（5×5 Polybius）**、**QWERTY 键盘换位**、**仿射密码 `affine_a*_b*`**、Morse、Bacon（A/B）、Unicode Braille、ROT13/ROT47/Atbash、**Caesar 1–25 最优移位**、**栅栏密码 Rail Fence（2–10 栏）**、有限步 **Brainfuck / Ook!** 解释器（上限 200,000 步）、已校准的 **社会主义核心价值观** 解码（完整支持 `10`/`11` 双前缀）。
- **多层自动剥皮（`chain`）**：最多 8 层递归自动选择最高分可读层并输出完整 `trace`，评分加入英文字符/词频权重防 `rot47` 干扰，命中 `flag{...}` 即停。

---

## 6. 文档、磁盘、内存与容器取证（`ctfkit.py forensics`）

```powershell
python -I $CK forensics doc.pdf --kind pdf --out-dir out_pdf/
python -I $CK forensics sheet.xlsx --kind office
python -I $CK forensics image.tar --kind docker --out-dir out_docker/
python -I $CK forensics app.db --kind sqlite
python -I $CK forensics ./leaked_repo --kind git
python -I $CK forensics Security.evtx --kind evtx
python -I $CK forensics NTUSER.DAT --kind reg
python -I $CK forensics access.log --kind weblog                # Web 访问日志分析 + SQLi 盲注自动还原
```
- **PDF**：统计 `%%EOF` 增量修订版本、元数据、`/JS`/`/OpenAction`、批注、内嵌附件自动落盘，并专查**白底白字（`color>=0xF5F5F5`）与极小字号（`size<2.0`）隐形文本**；复杂加密/流解压可配 WSL **`qpdf`** 与本地 `pdf-parser_V0_6_5.py`。
- **Office / OLE**：OOXML（`.docx`/`.xlsx`/`.pptx`）扫描 `hidden`/`veryHidden` 工作表、批注、`customXml`、**`word/document.xml` `ElementTree` `<w:vanish>`/`<w:color w:val="FFFFFF">` 隐藏文字**与 `w:delText` 修订删除；含宏文档直接调 **`oletools.olevba`** 提取宏代码。
- **WebLog（`--kind weblog`）**：自动识别 Nginx/Apache 日志，统计高频 IP、状态码、可疑载荷、flag 并直接联动 `_reconstruct_sqli_blind` 还原布尔/时间盲注。
- **Docker 容器镜像取证（2025–2026 高频）**：解析 `manifest.json`、`Env`、`Cmd`、`history`，按时间顺序遍历所有 `layer.tar`，**自动检测 `.wh.*` whiteout 删除标记并从历史下层无损恢复被删文件**（落盘至 `out_docker/recovered_deleted/`）。
- **Git / EVTX / Windows 注册表取证**：
  - `git`：自动遍历 `log --all -p`、`stash list`、`branch -a`/`tag -l` 与 `git fsck --full --no-reflogs --unreachable --dangling`，逐一 `cat-file -p` 恢复悬空 blob/commit 并扫 flag；
  - `evtx`（`Evtx` 库）：统计事件 ID 分布，抓取高危事件（`4624/4625/4688/4104/7045/1102/4720/4732`）、PowerShell `-enc`/`FromBase64String` 与 flag；
  - `reg`（`regipy` 库）：递归扫描 `Run`/`RunOnce`/`Services`/`UserAssist`/`TypedPaths`/`BAM`/`SAM`/`Environment`/`Shell` 等持久化键与 flag。
- **SQLite / 磁盘 / 内存**：扫描全部表文本列 flag，并自动联动 `<DSH_HOME>/offline-corpus\tools\sqlite_forensics.py` 挖 freelist 残余；磁盘/Windows 工件配合 `mft_forensics.py`/`lnk_forensics.py`/`prefetch_forensics.py` + WSL `fls`/`icat`/`mmls`/`foremost`；内存镜像用 WSL `vol`（Volatility 3 2.28.2）。

---

## 7. 跨界 MISC 与原生 `vanguard_ctf` MCP 调用

- **跨界快捷入口**：
  - Git 泄露/悬空对象：`git log -p --all`、`git fsck --lost-found`、`git show <blob>`；
  - `.NET` / Unity / Java：`dnSpy.Console.exe`（无头反编译）、`UnityPy.exe`、`cfr-0.152.jar`、`SerializationDumper/s.jar`；
  - 跨架构二进制验证：WSL **`qemu-x86_64`** / **`qemu-arm`**（`qemu-user` 已装）；图像备选 OCR：WSL **`tesseract`**。
- **2025–2026 现代取证扩展（v2026.20.0）**：
  - **QUIC / HTTP/3 流量**：`ctfkit.py pcap <file>` 自动置位 `hints.has_quic` 并提示配合 `--tls-keylog <SSLKEYLOGFILE>` 解密 TLS 1.3 / HTTP/3 流与 QPACK 头部；
  - **SQLite `-wal` 预写日志**：`ctfkit.py forensics <db_or_wal>` 自动检测同目录 `<db>-wal` 或独立 WAL 文件（magic `0x377f0682`/`0x377f0683`），解析帧数、页大小与检查点并提取可见字符串与 flag；
  - **Kubernetes `etcd` / BoltDB 快照**：`ctfkit.py forensics <snapshot.db> [--kind etcd]` 自动识别 BoltDB magic（`0xedda0ced`），只读扫描 `/registry/...` 键路径并自动脱敏私钥块；
  - **EVTX + Sysmon 关联**：`forensics --kind evtx` 重点事件新增 Sysmon 事件 ID `1`（进程创建）、`3`（网络）、`10`（进程访问）、`11`（文件创建）、`13`（注册表值）、`22`（DNS 查询）；
  - **无 schema Protobuf 线协议**：`ctfkit.py protobuf <file_or_hex>`（MCP `protobuf_decode`）快速还原嵌套字段树与 `schema_guess`。
- **DASCTF 2026 实战补强（v2026.21.0）**：
  - **VNC/RFB PCAP 双层排查（`ctfkit.py pcap --vnc` / MCP `misc_pcap_analyze(vnc=true)`）**：自动重组 TCP 双向流并解析 RFB 3.3/3.7/3.8 Security Type 2 的 16B challenge + 16B DES response，直接输出 `john --format=vnc` 可用的 **`$vnc$*<CHALLENGE>*<RESPONSE>`** 哈希，同时提取 `ClientCutText`（msg 6）/`ServerCutText`（msg 3）；切记 **先验 VNC Auth 密码再看剪贴板文本**（`A Spy Swan Song` 中 `ClientCutText` 实为诱饵 flag）。
  - **ZIP Hashcat 预处理与 bit-3 数据描述符（`ctfkit.py zipkit --hashcat` / MCP `misc_zip_attack(hashcat=true)`）**：自动检测 ZipCrypto / WinZip AES 与 bit-3 数据描述符（`0x0008`），推荐准确 mode（AES `13600`、bit-3/混合 `17225`、单压缩 `17200`、单存储 `17210`、多压缩 `17220`），调用 WSL `zip2john` 后**自动剥离前置 `filename:` 前缀**，避免 Hashcat 报 `Signature unmatched / No hashes loaded`。
  - **PNG 尾部字节倒序识别与自动雕刻（`ctfkit.py png <file> --out-dir <dir>`）**：`triage` 与 `png` 同时扫描 `trailing` 及 **`trailing[::-1]`** 倒序字节流（检出 `reversed_jpeg`/`reversed_png`/`reversed_zip` 并按 `--out-dir` 自动写出 `trailing_carved_*` 完整图片）。
- **PCAP 魔数自动修复与流内层制品检测（v2026.30.0）**：`ctfkit.py pcap <file> [--fix-pcap out.pcap] --streams --out-dir <dir>` 自动识别并修复半字节交换/字节反转的 PCAP 魔数（如 `4d3c2b1a -> 4d3cb2a1`），对重组后的 TCP 流自动尝试有界 `zlib` 解压并识别内层 `pcap`/`kdbx`/`7z`/`elf` 魔数，同时标出前 4 字节清零的 ELF（`stripped_elf_header: true`）。
- **IDAT 整除约束的双改宽高 PNG 修复（v2026.30.0）**：`png --fix-crc` 在单边宽高扫描未命中后自动进入 Phase 2.5（`idat_divisor`），根据解压 `IDAT` 长度因数反推出候选 `(w, h)` 并验 IHDR CRC32，毫秒级还原同时篡改宽和高的 PNG。
- **KeePass KDBX 与 Python Marshal 静态取证（v2026.30.0）**：
  - `ctfkit.py forensics <file> --kind kdbx [--password <pw>]`：识别 KDBX3/KDBX4 签名，解密后不仅列出普通条目，还会单独检查**所有分组的 `group.notes`**（防把中间密文藏在组备注里）及 Base64 候选；KDBX4 离线掩码恢复可关注 Hashcat `-m 34301`；
  - `ctfkit.py forensics <file> --kind marshal`：使用 `xdis`（3.8–3.12）纯静态解包 `\xe3\x00\x00\x00` 代码对象或 `.pyc`，提取名称、变量与常量摘要而不执行未知字节码。
  - **盲水印（Blind Watermark）生态速查表**：单/双图盲水印未命中时，按库版本逐一排查而非重复调参：
    1. `guofei9987/blind_watermark` v0.4.x（DWT+DCT+SVD，需 `wm_shape` 或 `wm_len`）；
    2. `guofei9987/blind_watermark` v0.1.x / v0.2.x（历史 API 与随机种子差异）；
    3. `linyacool/blind-watermark`（纯 FFT 频域双图叠加，常需对比原图或观频谱对称斑）；
    4. `invisible-watermark`（`dwtDct` / `dwtDctSvd` / `rivaGan`，按 RGB/YCrCb 通道独立测试）。
- **DSH 0.3.0 原生 `vanguard_ctf` MCP（`toolLoading: eager`，开箱直调）**：
  - 已在 `cordis.patch.yml` 挂载 `mcp__vanguard_ctf__` **28 项工具**（含 `protobuf_decode`、`doctor_arsenal` 动态资源遥测、`remote_server_ops` 双模远端联动）：`triage_file`、`unpack_archive`、`misc_png_inspect`、`misc_zip_attack`、`misc_image_deep`（含 `--gilbert`）、`misc_audio_analyze`（含 `--enhance`/`--asr`）、`misc_pcap_analyze`（含 `--frames`）、`misc_text_decode`、`misc_forensics`（含 `sysmon_ir`）、`kb_lookup`、`waf_check`、`bin_analyze`、`lattice_solve`、`case_board`、`jwt_inspect`、`codec_xor_decode`、`net_gui_probe`、`doctor_arsenal`、`ai_model_forensics`、`web_session_audit`、`net_port_scan`、`cloud_config_audit`、`web_quick_recon`、`wsl_safe_run`、`web_fingerprint`、`web_js_recon`、`protobuf_decode`、`remote_server_ops`。
  - 同时预接线 GUI 依赖 MCP（默认 `disabled: true`，开启 IDA/JADX 插件后切回启用）：`ida_pro`（`127.0.0.1:13337/mcp`）与 `jadx`（`run_jadx_mcp.py`）。


## 补充专题：Unicode 隐写 / BiDi 原字节保护 / PDF 增量修订 / C2PA（来自 `ljagiello` & `ookini-kawaii` 2026 更新）

- **Variation Selectors（变体选择符）隐写**：`U+FE00..U+FE0F`（映射到 `0..15`）与 `U+E0100..U+E01EF`（映射到 `16..255`）常夹带在可见字符或 emoji 后隐藏整段字节流；`ctfkit.py textsteg --file <f> --mode zw`（或 `auto`）已内置自动解码 `unicode_variation_selectors`。
- **Unicode BiDi / Trojan Source（`U+202A..202E`, `U+2066..2069`, `U+200E/F`, `U+061C`）**：`ctfkit.py triage` 与 `textsteg` 现会自动报告 `bidi_controls` 与 `bidi_warning`；**若 BiDi 控制字符出现在源码字面量、校验口令或比较串中，务必按原字节保留，切勿误删！**
- **UTF-16 大小端反转 & 中文乱码修复**：`textsteg` 在 `auto`/`zw`/`esoteric` 模式新增 `unicode_repairs`，自动尝试 `utf-16-be`/`utf-16-le` 字节对翻转与常见中文乱码逆向（如 `gbk -> utf-8`、`latin-1 -> utf-8` 还原 `浣犲ソ` → `你好`）。
- **PDF 增量更新（多 `%%EOF` 历史修订）**：`ctfkit.py triage` 检测到 `%%EOF >= 2` 会提示 `pdf_eof_revisions`；调用 `ctfkit.py forensics <pdf> --kind pdf --out-dir out/` 会**只读不改原文件**自动按每个 `%%EOF` 切分历史修订 `pdf_rev_N.pdf`、对比增删行 `diff_preview` 并合并 `earlier_revisions[].flags`。
- **C2PA / JUMBF 隐藏段（APP11）**：`ctfkit.py triage` 已加入 `jumb` / `c2pa` 特征扫描；遇到 AI 生成图或新闻图取证时注意检查 JUMBF 清单及隐藏 `APPn` 段。
- **更多 `field-notes.md` 速查**：上游 `dsh-ctf-solver-preset/skills/upstream/{ctf-crypto,ctf-forensics,ctf-misc}/field-notes.md` 已同步至 2026-12-24 最新版（含 C `srand`/`V8 XorShift128+` 恢复、SPN S-box 交集、CRC32 GF(2) 碰撞、33C3/BCTF 受限 Shell 逃逸等）。

---

## 8. 企业 IR / Sysmon + PCAP + 自定义 C2 关联取证与“防爆破死循环”熔断

- **关联取证（`ctfkit.py forensics <sysmon.jsonl|bundle.zip> --kind sysmon_ir --out-dir out/`）**：
  - 自动剥离 `\\Noise\\` 等背景噪声进程，按 `ProcessGuid`/`ParentProcessGuid` 重建真实攻击链（`EventID 1/3/11/13/22`）；
  - 自动提取 DNS 隧道分片（`<id>.<sess>.<seq>.<total>.<chunk>.<crc>.<domain>`），与 Sysmon 真进程交叉过滤 PCAP 污染/诱饵分片并尝试 Base32/Base64/Hex 重组落盘；
  - 生成 **`artifact_inventory`** 强制清点全部未解释高熵工件（**ZIP 注释 Base64/Hex、PCAPNG Option Comment、二进制尾附、注册表异常数组**），防止在遗漏真线索时陷入无意义的 PBKDF2 暴力循环。
- **自定义二进制 C2 帧探测（`ctfkit.py pcap <file> --frames --out-dir out/`）**：
  - 按双向 TCP/UDP 五元组统计重复 4 字节 magic 前缀、帧长分布与 `c2s`/`s2c` 结构，快速区分真会话与诱饵会话。
- **高熵注释与防死循环熔断**：
  - 遇到压缩包先看 `triage` 输出的 `zip_comment_info`（**切勿仅看截断前 200B 就判定为无用数据**）；
  - 任何 KDF/迭代爆破若连续测试 2–3 类合理参数仍零命中，先回头核对 **未解释工件清单**（ZIP comment、PCAPNG comments、Loader 真实算法/配置字段、注册表值、其他流），不要一头扎进千万次盲扫。

## 9. 全赛制 MISC 补齐：语音增强/ASR + Gilbert 逆置乱 + 硬件/RF + PyJail/交互游戏

- **语音增强与离线 ASR（`ctfkit.py audio <wav|mp3> --enhance --asr --out-dir out/`）**：
  - `--enhance` 无需联网下载模型，直接输出 300–3400Hz 带通滤波、STFT 谱减降噪、`0.8x` 放慢与立体声 `L-R`/`L+R` 差值 WAV；
  - `--asr` 自动探测本地已装离线引擎（`faster_whisper` / `whisper` / `funasr` / `sherpa_onnx` / `vosk`）；多模型结果不一致时优先人工复听 `enhanced_denoise.wav` 与 `enhanced_slow_08x.wav`。
- **Gilbert 空间填充曲线逆置乱（`ctfkit.py imgdeep <img.png> --gilbert --out-dir out/`）**：
  - 支持任意宽高矩形图像的 2D 广义 Hilbert 曲线正/逆重排（与 `--arnold` 互补），按总变差（TV）自动选优并双极性扫码。
- **Hardware / IoT / RF / SDR & 协议取证**：
  - 逻辑分析仪导出（`.sr`/`.sal`/CSV）：按 SPI/I2C/UART/CAN 时钟边沿与帧格式解码；射频/音频调制优先用 WSL `multimon-ng` / `minimodem` / `sox`；固件先 `binwalk`/`unpack` 再转 `ctf-reverse`。
- **PyJail / Bash Jail / 交互游戏 / 区块链 Web3**：
  - 受限沙箱优先枚举可用内置/属性/AST/帧对象与编码绕过（参见 `universal-ctf.md`）；交互算法游戏先用最小模拟脚本验证协议与胜利条件再批量运行；智能合约/Web3 先复核权限、重入、精度舍入、闪电贷预言机与链下签名验证。
