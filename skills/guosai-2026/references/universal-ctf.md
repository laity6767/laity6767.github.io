# 全赛制通用 CTF 极速战术卡（Jeopardy / AWDP / 沙箱 / Web3 / OSINT / Mobile）

> 参考卡，不是流程：按题目证据取舍，可跳读，也可只取其中一段。

本页补充国赛五域之外的通用赛道与全赛制提速工具链，目标是无论**国内联赛、国际 Jeopardy 还是 AWDP 攻防修复赛**，都能在最短时间拿到并保住有效 Flag。

---

## 1. 全赛制 60 秒极速启动链（消除体力活）

1. **压缩包附件** → 直接跑一键安全解包（自动修 GBK 中文文件名、自动检测并剥离 ZIP 伪加密、递归解包并批量识别图片 QR 码与文件指纹）：
   ```powershell
   python -I <DSH_HOME>/local-bundles/dsh-guosai-preset\tools\ctfkit.py unpack <archive> --out ctf-work/<cid>
   ```
2. **ELF / PE 二进制** → 3 秒画像 + 密码学常量扫描 + 10 秒无头 IDA Hex-Rays F5 伪代码：
   ```powershell
   python -I <DSH_HOME>/local-bundles/dsh-guosai-preset\tools\ctfkit.py bininfo chall
   python -I <DSH_HOME>/local-bundles/dsh-guosai-preset\tools\ctfkit.py decompile chall --out-dir ctf-work/<cid>
   ```
3. **图片隐写/杂项** → `ctfkit.py stego img.png --deep` 一次出 PNG 元数据、QR/条码解码、RGBA Alpha 与交错 LSB 候选；编码文本用 `ctfkit.py codec`。
4. **JWT / 格密码 / 已知部分素因子** → `ctfkit.py jwt <token>` 秒扫 `alg:none` 与弱密钥；RSA/格密码调用 `gmpy2` 加速的 `lattice_math.py`（Wiener/共模/Håstad/Coppersmith/`known-factor`/LLL/CVP/背包）或 WSL `fpylll`。
5. **静默 TCP 端口 / 远程桌面 / Kiosk 二维码** → 遇到无 banner 端口先 `ctfkit.py netprobe <host> <port>`，识别 RFB/VNC 后用 `ctfkit.py vnc probe|shot|act` + `screen diff|qr-prep|ocr` + `totp "otpauth://..."`（详见 `references/remote-gui-and-triage.md`）。
6. **`misc` 元信号与泄露跳板** → 把 `misc` 视作“真实类别被隐藏”的二阶信号，先按 magic 重分诊；Web 扫到 `.env`/`APP_KEY`/`.git` 时把命中当跳板立即读响应体重放，不止步于报告存在。
7. **WSL 原生高速 I/O**：在 WSL Kali 运行 `binwalk -e`、编译、符号执行或跑大量文件提取时，**先拷入 `/tmp/ctf-<cid>` 再操作**（比 `/mnt/e/` 9P 跨盘 I/O 快一个数量级），完事只把产物拷回工作目录。

---

## 2. 沙箱与 Jail 逃逸（PyJail / BashJail）

- **PyJail**：
  - 先探过滤边界（禁点 `.`、禁引号、禁下划线 `_`、禁括号、AST 白名单、Unicode 规范化还是 `sys.addaudithook`）。
  - 常见绕过原语：
    - 恢复内置/执行链：`().__class__.__bases__[0].__subclasses__()` 定位 `os._wrap_close`/`subprocess.Popen`/`_frozen_importlib.BuiltinImporter`；
    - 绕过禁引号/下划线：`getattr` + `chr()` 拼接、`bytes.decode()`、`dict(a=1)` 键名、f-string 格式化；
    - Unicode 兼容等价（NFKC）：`𝔭𝔯𝔦𝔫𝔱`、`ᵉˣᵉᶜ`、全角字符在 Python 标识符归一化后仍可解析执行；
    - 字节码/装饰器/异常回显：`@exec` 装饰器写法不用括号；`raise Exception(open(...).read())` 通过报错回显结果。
  - 若有 `audit hook` 拦 `os.system`/`open`：查放行模块（`posix`/`_posixsubprocess`/`ctypes`/`mmap`/`fcntl` 或已导入对象上的侧门）。
- **BashJail / Restricted Shell（rbash）**：
  - 先试允许的内建命令（`echo`、`printf`、`declare`、`compgen -c`、`export`）和可用符号（`${PATH}`、`*`、`?`、`$'\x2f'`、反斜杠）；
  - 无空格/斜杠读文件：`${IFS}`/`<`/`{cat,flag}`、利用 `$PATH` 或 `$PWD` 切片拼 `/`（`${HOME:0:1}`）；
  - 无字母执行：`$'\xxx'` 八进制或 `$0`、通配符 `/bin/???`（注意唯一匹配）；
  - 常用跳出：`vi/less/more/awk/find/git/tar/python` 等可交互子命令执行 shell。

---

## 3. Web3 / 智能合约（EVM / Solidity）

- **侦察**：先看合约源码、ABI、部署网络/RPC、链上余额与交易历史；确认求解目标是 `isSolved() == true` 还是读状态/事件。
- **高频漏洞清单**：
  - **`private` 状态变量可读**：链上无秘密，直接 `eth_getStorageAt(addr, slot)`（注意动态数组 `keccak256(slot)`、mapping `keccak256(abi.encode(key, slot))`、紧凑打包变量偏移）。
  - **重入（Reentrancy）**：`call{value:...}("")` 先转账后更新余额；跨函数/只读重入注意 `view` 函数读未更新的共享状态。
  - **委托调用（`delegatecall`）与存储槽错位**：逻辑合约修改 `slot 0` 实际覆盖代理合约的 `owner`/`implementation`。
  - **价格预言机与闪电贷操纵**：单 DEX 池即时储备量 `getReserves()` 定价可被同一交易内大额 Swap 拉偏；`ERC4626` 首存通胀攻击（Donation attack）。
  - **签名与随机数漏洞**：`ecrecover` 返回 `address(0)` 未校验、`s` 可塑性、`nonce`/`chainId`/域分隔符缺失导致跨合约或跨链重放；用 `blockhash`/`block.timestamp` 当随机源可在同区块合约预测。
  - **初始化与权限**：代理/库合约漏调 `initialize()`、构造函数名拼写错误、`tx.origin` 钓鱼认证、自毁强制注资（`selfdestruct` 打破 `address(this).balance == X` 断言）。

---

## 4. OSINT 与 Malware 样本分析

- **OSINT（配合 `ctf-osint`）**：
  - 先严格遵守比赛规则（仅查公开信息、不攻击真实个人/无关资产）。
  - 优先廉价线索：图片 EXIF/GPS/相机型号、文件名/PDF 作者字段、Git 提交历史里的邮箱/用户名、证书 SAN/域名历史、DNS `TXT`/`SPF`、公开源码平台用户名复用交叉关联。
  - 地理定位：路牌文字、电线杆制式、太阳方位角与阴影长度、植被与建筑风格、公交/商店招牌反查；经纬度按题面精度与误差范围格式化。
- **Malware / 恶意文档分析（配合 `ctf-malware`）**：
  - **铁律：绝不在宿主机直接执行未知样本**；先做 `ctfkit.py triage` 与 `bininfo`。
  - 宏/文档：OLE/Office 用 `olevba` / `oleid`（venv 已装 `oletools`），PDF 查 `/JS` / `/OpenAction` / `/EmbeddedFiles`。
  - 混淆脚本：PowerShell `-EncodedCommand` / Base64 / XOR / 环境变量拼接可直接改写最后一跳 `Invoke-Expression`/`eval` 为打印；.NET 用 `dnfile` 查元数据与字符串表。
  - C2/载荷提取：重点找 RC4/AES/单字节或滚动 XOR 密钥（结合 `bininfo` 常量定位与 `ctfkit.py xor --brute`），解出配置与硬编码域名/Flag。

---

## 5. Mobile 与游戏客户端（APK / Unity / Flutter）

- **Android APK（配合 `ctf-reverse` 与 `android-pentesting-tricks`）**：
  1. `apktool d app.apk` 解包看 `AndroidManifest.xml`（exported Activity/Service/Receiver/Provider、自定义 Scheme、权限、是否 `debuggable`）与 `assets/`、`res/values/strings.xml`；
  2. JADX 打开查 Java/Kotlin 核心逻辑（或检索 `System.loadLibrary` 定位 `lib/*.so` 走 `ctfkit.py bininfo` + `decompile`）；高频全局搜索词：`http://`、`https://`、`key`/`secret`/`password`、`Cipher`/`AES`/`encrypt`/`decrypt`、`sign`/`md5`/`sha256`/`hmac`、`WebView`/`addJavascriptInterface`/`setJavaScriptEnabled`、`OkHttp`/`Retrofit`/`HttpURLConnection`、`SharedPreferences`/`SQLiteDatabase`；正则：`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`（JWT）与 IPv4/手机号硬编码；
  3. 常见漏洞：导出组件 Intent 重定向读私有文件、WebView `addJavascriptInterface` / `file://` 跨源、硬编码 AES 密钥/证书、不安全加密模式；动态 Hook（需授权设备/模拟器）用 `frida` / `objection` 绕过 root 检测与 SSL pinning。
- **游戏 / 跨平台框架**：
  - **Unity Mono**：直接用 `dnSpy.Console.exe`（路径见 `ctfkit.py arsenal`）无头反编译或 `dnfile` 解析 `Managed/Assembly-CSharp.dll` 查校验与存档加密；
  - **Unity IL2CPP**：提取 `libil2cpp.so` + `global-metadata.dat` 恢复函数名与偏移后送 IDA 无头分析；
  - **Flutter / Electron**：Flutter 核心逻辑在 `libapp.so`（Dart AOT snapshot，查符号与字符串定位）；Electron 解包 `app.asar` 后读渲染/主进程 JS 源码。

---

## 6. AWDP / AWD 快速热修复（衔接 `awdp` / `awd-patch-kali`）

- **原则：最小改动 + 不破坏 Check 接口（Availability）+ 保留原文件备份**。
- **Web 补丁**：先定位可利用入口与认证缺失处，做白名单参数校验/类型强转/`escapeshellarg`/禁用危险反序列化或危险路由；改完立即测一遍正常功能响应。
- **Pwn 二进制补丁**：
  - 优先最小汇编级修补（如把 `gets` 改成受限 `fgets`/`read`、把 `printf(buf)` 改成 `printf("%s", buf)`、在 `free(ptr)` 后把指针清零防 UAF、修正整数溢出长度检查）；
  - 空间不够时用空闲 `.eh_frame` 段写跳板补丁；保存前校验可执行权限位与 check 脚本全通过，打包 `tar.gz`（含 `update.sh`/`patch.sh`）按 `awd-patch-kali` 规范检查文件权限与归档结构。

---

## 7. 多题抢分、平台接入与五层格式反推

1. **CTFd 一键拉题与账本管理**（仅从环境变量读取凭据，绝不将 Token 写入脚本或日志）：
   ```powershell
   $env:CTF_URL = "https://ctf.example.com"
   $env:CTF_TOKEN = "<user-token>"
   python -I <DSH_HOME>/local-bundles/dsh-guosai-preset\tools\ctfkit.py ctfd list
   python -I <DSH_HOME>/local-bundles/dsh-guosai-preset\tools\ctfkit.py ctfd pull --out ctf-work
   ```
   - `ctfd list` 按未解优先、已解队数降序排列（先抢高确定性快分题）。
   - 多题并行时用 `ctfkit.py case set --dir ctf-work --id <cid> --status working --owner <worker>` 锁题防重做。
   - 提交前先跑 `ctfkit.py case submit-check --dir ctf-work --id <cid> --flag "<cand>"`；若曾被判错则用 `case reject` 登记 SHA-256，严防重复错交触发限流/扣分。
2. **提交失败但核心值确信无误**：立即加载 `ctf-flag-format-recovery` 做五层排查（字段数 → 顺序 → 表示法〔十进制/十六进制/大小写/前导零/截断〕→ 分隔符 → 包装前缀），每次只改一层；剩余提交次数 ≤3 时暂停盲交并向用户确认。
3. **非 CTFd / 停滞治理**：需要浏览器/Cookie 操作时加载 `ctf-platform-ops`；卡点停滞或需要交接时加载 `ctf-competition-playbook` 维护精简 `case.md`。
