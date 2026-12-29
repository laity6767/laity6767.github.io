# CTF 练手与情报资源（持续锻炼 Agent 能力）

> 参考卡，不是流程：按题目证据取舍，可跳读，也可只取其中一段。

> 目的：给 Agent 与选手一份「去哪练、练什么、怎么验证」的清单。链接是公开入口；断网赛场无法访问时，改用已装工具与本包 `ctfkit.py` 做离线演练。

## 1. 综合题源 / 近期赛题归档

| 资源 | 入口 | 用途 |
|---|---|---|
| CTFtime（赛程 + Writeup 索引） | <https://ctftime.org/> | 找近期比赛、按年份/赛事查 writeup |
| CTF-Archives（GitHub 组织） | <https://github.com/CTF-Archives> | 历年赛题与附件归档（含国内赛事） |
| 强网杯 2026 初赛 41 题 Writeup | <https://github.com/ThanatosXingYu/qwb2026s10_writeups> | 近期 Pwn/Web/Crypto/Misc/Reverse 综合参考 |
| CISCN × 长城杯官方/社区归档 | <https://github.com/CTF-Archives/2025-CCB-CISCN-Quals>（及 `2025-CCB-CISCN-Semis`、`2024-CCB-CISCN-Quals`） | 国赛/长城杯历届真题环境、Docker 与选手 WP |
| 先知社区 2025 长城杯/CISCN WP | <https://xz.aliyun.com/news/17305>（综合）、<https://xz.aliyun.com/news/17342>（Pwn/Minihttpd）、<https://xz.aliyun.com/news/17295>（Web-Git） | 国赛初赛 Crypto/Web/Pwn/渗透提权复盘 |
| CISCN 2025 初赛 Writeup | <https://bili33.top/posts/CTF-CISCN2025-Preliminary-round-Writeup/> | 国赛初赛题型参考（SSTI/LFI/取证/ezCsky 等） |
| 看雪论坛 CTF 版 | <https://bbs.kanxue.com/forum-37-1.htm> | 国内赛题讨论与 wp 线索 |
| 先知社区 | <https://xz.aliyun.com/> | Web/AI 安全实战与出题复盘 |

## 2. 官方/平台练手（按域）

| 域 | 平台 | 入口 |
|---|---|---|
| 综合入门 | picoCTF | <https://picoctf.org/>（archive: <https://play.picoctf.org/practice>） |
| 二进制/Pwn 系统训练 | pwn.college | <https://pwn.college/> |
| 密码学专项 | CryptoHack | <https://cryptohack.org/> |
| Web 专项 | PortSwigger Web Security Academy | <https://portswigger.net/web-security> |
| 综合靶场 | Hack The Box | <https://www.hackthebox.com/> |
| 综合靶场 | TryHackMe | <https://tryhackme.com/> |
| Linux 命令行/基础 | OverTheWire | <https://overthewire.org/wargames/> |
| 经典 Pwn | pwnable.kr | <https://pwnable.kr/> |
| 经典 Pwn | pwnable.tw | <https://pwnable.tw/> |
| 综合挑战 | Root-Me | <https://www.root-me.org/> |
| 国内综合 | 攻防世界 | <https://adworld.xctf.org.cn/> |
| 国内综合 | BUUCTF | <https://buuoj.cn/> |
| 国内综合 | CTFHub | <https://www.ctfhub.com/> |
| 逆向/恶意样本（进阶） | Flare-On（Mandiant） | <https://flare-on.com/>（历年题在 GitHub 归档） |
| 代码审计/进阶逆向 | 看雪、CTF-Archives 的经典赛题 | — |

## 3. AI 安全专项练手

| 资源 | 入口 | 用途 |
|---|---|---|
| ISCTF 2026 AI 安全出题实录 | <https://xz.aliyun.com/news/93409> | tokenizer 指纹 / 提示注入 / RAG / GEO / Skills / MCP / 蜜罐 |
| 2026: An AI Odyssey / Global Cyber Skills Benchmark / ARKX MCP | — | `In a Pickle`（`__reduce__`）、LLM 注入与 MCP 工具链越权实战参考 |
| prompt-injection-ctf | <https://github.com/ppradyoth/prompt-injection-ctf> | 提示注入、间接注入、jailbreak、agent 工具滥用小练习 |
| llm-sec.dev 月度 Agent Security Challenge | <https://www.llm-sec.dev/> | MCP / 工具调用 Agent 安全演练 |
| OWASP GenAI / LLM Top 10 | <https://genai.owasp.org/llm-top-10/> | 大模型应用风险清单 |
| Garak（已装 venv） | `garak --help` | LLM 扫描器/对抗探测（参考用） |
| 本包 `ctfkit.py tokens` | — | tokenizer id → 文本解码练习 |

## 4. 工具文档 / 参考

- pwntools 文档与命令行工具：<https://docs.pwntools.com/en/stable/>
- pwndbg（GDB 插件）：<https://github.com/pwndbg/pwndbg>（Kali `/opt/pwndbg`）
- GEF（Kali 默认 gdbinit）：<https://github.com/hugsy/gef>
- angr：<https://docs.angr.io/>
- ROPgadget / ropper / one_gadget：各自 `--help`
- CyberChef（编码链参考）：<https://gchq.github.io/CyberChef/>
- libc 数据库（远程 libc 识别）：<https://libc.rip/>
- 固件/取证：binwalk、firmware-mod-kit（Kali `/opt/firmware-mod-kit`）、Volatility 3（WSL Kali `/usr/local/bin/vol` 2.28.2 已装）

## 5. 离线演练清单（无网时也能练 Agent）

1. **热身（各 1–2 分钟）**
   - `ctfkit.py doctor` → 读到本机能力；`triage` 一个 PNG/ZIP/ELF 看输出字段。
   - `ctfkit.py xor --brute`：用 `0x41` 对一段 `flag{...}` 文本做 XOR，确认爆破命中。
   - `ctfkit.py tokens`：自己造一个 `tokenizer.json`（vocab + added_tokens）验证 byte-level 解码。
   - `ctfkit.py codec`：把 flag 做 hex/base64/URL/ROT13/Base85/二进制 ASCII 变形再解回。
   - `ctfkit.py jwt`：自造一个弱密钥 HS256 JWT，验证解码与爆破命中。
   - WSL 工具快验：`wsl -d Kali-Linux -- vol -h`、`wsl -d Kali-Linux -- upx -V`。
2. **Crypto**
   - 用 `sympy` 写 RSA 小指数/共因子/费马分解；`gmpy2` 写 `gcd/invert/pow`。
   - 跑一遍 `references/recent-trends-2026.md` 的 vmshare / zkRSA 思路（自造小参数玩具版）。
3. **Reverse**
   - 写一个带简单 XOR/ROT/RC4 自解密的 C 程序（`gcc`），用 `objdump + gdb` 逆出输入。
   - 用 `uncompyle6`/`pycdc` 对一个 `.pyc` 反编译。
   - 用 `angr` 解一个小型逆向约束（`angr.Project`）。
4. **Pwn**
   - 编译一个栈溢出（`gcc -fno-stack-protector -no-pie`），用 `checksec`→`cyclic`→pwntools 本地拿 shell。
   - 编译一个 `malloc/free` 菜单做 UAF，用 `gdb`(GEF/pwndbg) 观察 tcache。
5. **Web**
   - 本地起一个 Flask/Django 小服务，练 SSTI/SSRF/上传/LFI/越权；用 `curl` 与 `requests` 复现。
   - 用 `flask-unsign` 解/签名 cookie；用 `arjun` 找参数。
6. **Misc / 取证**
   - 用 Python/PIL 造 LSB 隐写图 → `ctfkit.py stego` 检出。
   - 用 `scapy` 造 pcap → `tshark` 提取；用 `pyzbar` 解二维码。
7. **AI 安全**
   - 写一个本地小 LLM/提示模板靶子，练「提示注入 + 输出编码绕过」；用 `ctfkit.py tokens` 练 token 解码。
   - 读 `references/ai-security.md` 第 8 节与 `references/recent-trends-2026.md` 第 1 节。

## 6. 练后复盘模板

```text
题源 / 链接 / 日期：
题型：Crypto|Misc|Web|Reverse|Pwn|AI
入口信号 → 走的链路（引用 references/attack-chains.md 编号）：
第一步判别实验与数字：
最终凭据证明（命令/输出/哈希）：
卡点与换路原因：
可复用脚本/命令：
```

把复盘放进 `ctf-work/<cid>/NOTES.md`；同类题的成功命令沉淀为脚本，下次直接复用。
