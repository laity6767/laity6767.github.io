# 离线情报检索、本地武器库与防并发黑板（kbkit + ARTEX 资产）

> 参考卡，不是流程：按题目证据取舍，可跳读，也可只取其中一段。

本页整理本机已接入 `ctfkit.py`（底层模块 `kbkit.py`）的**零拷贝离线数据库、统一 FTS5 + `rg.exe` 检索引擎、ARTEX 原生 Windows 武器库、精选独立取证/审计脚本**，以及**防并发黑板与 Guardian 门闩**。

**架构原则**：绝不把上千份技能塞进 DSH 常驻目录；**薄常驻路由 + 毫秒级离线 FTS5/ripgrep 检索**，既保护上下文窗口，又能在几毫秒内调出弹药。

---

## 1. 四层离线检索与 2 次查询预算上限

遇到指纹、组件版本、报错、混淆模式或未知题型时，**先查本地索引再手搓 payload**；但遵守**硬预算上限：最多 2 次检索**。若两次查询都无可执行结果，立即停搜、直接探测目标本身（并参考返回的 `retry_hints` 同义词）。

```powershell
# 统一入口（也可用 python -I ...\kbkit.py）
$CK = "<DSH_HOME>/local-bundles/dsh-guosai-preset\tools\ctfkit.py"

# 1) 213,274 条离线 CVE（至 2026-09，零拷贝只读 FTS5，约 1-6 ms）
python -I $CK cve "thinkphp" --year ">=2023" --limit 8
python -I $CK cve --show CVE-2025-29927

# 2) 9,580 条实测 PoC、WAF 绕过与负向情报（knowledge.db，含 positive/negative 极性）
python -I $CK poc "nginx alias" --polarity all --limit 8
python -I $CK poc "thinkphp" --verified-only --limit 5
python -I $CK poc --show <id_or_code>

# 3) 14,506 份本地 Nuclei YAML 模板（返回本地绝对路径 + 即用 nuclei.exe 命令）
python -I $CK nuclei "CVE-2025-29927"
python -I $CK nuclei "springboot" --severity critical,high --limit 10
python -I $CK nuclei --show CVE-2025-29927

# 4) 统一多语料库路由 / FTS5 检索 / DSH 解包 rg.exe 精确正则 / 安全有界读取
python -I $CK kb stats
python -I $CK kb route "SQL 注入"
python -I $CK kb search "jsvmp" --source offline_packs --limit 8
python -I $CK kb search "猫脸" --source offline_packs --limit 6   # 已内置 9 组中文 Misc/取证同义词（猫脸/盲注/伪加密/隐写/流量/音频/视频/压缩包/取证）
python -I $CK kb search "ollama" --domain ai-infra-security --limit 8
python -I $CK kb search "deserialization" --source chains --limit 6
python -I $CK kb rg "CVE-2025-29927" --corpus nuclei --limit 10
python -I $CK kb read "<abs_path>" --lines 1-120
```

### 语料库覆盖总览（`vanguard-corpus.sqlite`）

| `--source` | 本地来源 | 内容价值 |
|---|---|---|
| `tgsec` | `<可选 VANGUARD_ARTEX_ROOT>\redteam\kb-tgsec` | 27,520 文件 / 30 域，含 `AI-Infra-Guard` 4,509 条 AI 设施 YAML 规则、中文 OA/组件/WAF/CTF 实战 |
| `chains` | `ARTEX\app\skills\chains-*` | 8 个模块 **9,106 条苏格拉底战术决策链**（卡住、换轴、收口判据） |
| `artex_skills` | `ARTEX\app\skills\*`（跳过 `_domains` 防重） | 56 份原生技能，含 `api-recon`（未认证 SPA mock/stub 接口收割）、`host-enum`、`code-audit` |
| `qq_skills` | `<可选技能语料>\...\skills` | 过滤掉 stub/噪声后的高质量技能：V8/Kernel/Heap/ROP、Java 9 份审计、PHP 35 份审计、密码/取证 |
| `offline_packs` | `<DSH_HOME>/offline-corpus\packs` | 6 套精选解压包：`hello-js-reverse`、`jsr-reverse`、`secknowledge-2026-ai`、`ghsa-go-python-audit`、`defihacklabs-web3`、**`user-ctf-handbooks`（TMCS Misc/Web + 叁玖 CTFMisc 12 章，14 份 Markdown / 791,501 B）** |
| `btfly_dsh` | `CTF-BTFly\defaults\skills` + `<DSH_HOME>/skills` | 107 份 BTFly 技能 + 本地 `edgeforge`/`cleartrace`/`ctf-*`/`ics-*` |
| `nuclei` | `~/nuclei-templates`（回退 ARTEX） | 14,506 份 YAML 模板索引（按 CVE/目录标签/严重度即时匹配） |

> 安全边界：`kb read` 只允许读取上述白名单语料根内文件，并硬拒绝 `jwt.key`、`config.json`、`gate.path`、`traffic.log`、`miyao`、`.env`、`pgdata`。

---

## 2. 本地武器库发现与 Windows 调用暗坑（`ctfkit.py arsenal`）

```powershell
python -I $CK arsenal                     # 全量清单
python -I $CK arsenal --category web      # 按类别过滤: web|recon|tunnel|ad|forensics|reverse|wordlists|scripts|dbs
```

### 2.1 ARTEX 原生 Windows 武器（`<可选 VANGUARD_ARTEX_ROOT>\app\data\tools\`）

- **漏洞与探测**：`nuclei.exe`（**务必加 `-t <本地模板路径> -duc` 禁用联网更新**）、`ffuf.exe`、`fscan.exe`、`gogo.exe`、`subfinder.exe`、`naabu.exe`、`dnsx.exe`、`gospider.exe`、`httpx`、`katana`。
- **隧道与代理**：`chisel.exe`、`frpc.exe`、`frps.exe`、`ligolo-agent.exe`、`ligolo-proxy`、`suo5`（配套 `suo5-payloads/{suo5.php,jsp,aspx}`）、`mihomo\mihomo-windows-amd64.exe`。
- **Windows / AD / 逆向与工具**：`laZagne.exe`、`mimikatz.exe`、`7zr.exe`、`sqlmap.cmd`（1.10.10）、`nxc.cmd`（1.5.1）、`pypykatz.cmd`（0.6.13）、`dirsearch\dirsearch.py`、`oneforall\oneforall.py`、`penelope.py`、`peass\{linpeas.sh,winPEASx64.exe}`。
- **便携 Python 3.13**（`python313\python.exe`）：预装 `impacket 0.14.0`（60+ 脚本位于 `python313\Scripts\`）、`UnityPy.exe`（Unity 资源提取）、`ddddocr.exe`（离线验证码识别）。
- **7 份本地字典**：`dir-common-10769.txt`（10K）、`dicc.txt`（9.7K）、`common.txt`、`subdomain-20024.txt`（20K）、`top_100.txt`、`subnames.txt`（95K）、`subnames_medium.txt`（880K）。
- **DSH 解包 `rg.exe`**：`rg`（系统 PATH 无 `rg` 时由 `kb rg` 自动调用）。

> **Windows 无扩展名 PE 坑**：`httpx`、`katana`、`suo5`、`ligolo-proxy` 是真实 Windows PE 可执行文件（`MZ` 头），但没有 `.exe` 后缀。在 `cmd.exe` 里直接敲名字会失败，请使用 **Python `subprocess.Popen([abs_path, ...])`** 或 PowerShell `& "<abs_path>" ...` 调用；`impacket` 请直接用 `python313\python.exe python313\Scripts\<script>.py`。

### 2.2 精选独立脚本（`<DSH_HOME>/offline-corpus\tools\`）

| 脚本 | 用途 |
|---|---|
| `java-vuln-scanner\scripts\scan_dependencies.py` | 离线扫描 `pom.xml`/`build.gradle`/JAR 依赖 CVE（配套 `..\references\java-vulnerability.yaml`） |
| `security_scan.py` | 通用 Web/代码静态扫描 |
| `smuggling_probe.py` | 原始 socket/TLS CL.TE / TE.CL / TE.TE 时序走私探针 |
| `sqlite_forensics.py` | SQLite 自由链表与 WAL 删除记录恢复 |
| `mft_forensics.py` | NTFS `$MFT` 已删除文件元数据解析 |
| `lnk_forensics.py` | Windows LNK 与 JumpList 解析 |
| `prefetch_forensics.py` | Windows Prefetch 执行历史解析 |
| `elf_analyzer.py` | 基于 `pyelftools` 的 ELF 结构与高熵分析 |
| `container_escape_check.py` | 容器逃逸面审计（Docker/cgroup/能力位） |
| `webshell_obfuscation.py` / `bash_obfuscation.py` | WebShell 与 Bash 混淆/过滤绕过测试生成 |

---

## 3. 防并发黑板、Guardian 门闩与 DSH 0.3.0 协作

`ctfkit.py case` 已升级为**跨进程锁 + `tmp + os.replace` 原子写 + 单调递增 `revision`** 的并发安全黑板（并发 subagent 不会互相覆盖 `ledger.json`）：

```powershell
# 1) 原子租约锁题（若已被他人持有且未过期，返回 exit=1 ALREADY_CLAIMED）
python -I $CK case claim --dir ctf-work --id <cid> --owner web-inject --ttl 1800

# 2) 记录发现 + 确定性 Guardian 门闩
#    申请 confirmed 但缺 --cmd/--evidence-path/--quote，或含"可能/疑似/might"等推测词，或长度<12：
#    不会丢弃，而是自动降级为 potential 并标注 demoted=true 与 demote_reasons！
python -I $CK case finding --dir ctf-work --id <cid> --state confirmed `
  --claim "Admin API returns private flag without auth check" `
  --cmd "curl -s http://target/api/admin/flag" --exit-code 0 --quote "flag{...}" `
  --falsify "If removing session still returns 401/403, claim is false"

# 3) 记录负向情报（防后续专家重复踩死路）
python -I $CK case rule-out --dir ctf-work --id <cid> --hypothesis "nginx alias traversal" --evidence "60 payloads returned 400(157B)" --negative-tag patched

# 4) 独立复测三态判定（AWDP 补丁/漏洞复核）
python -I $CK case retest --dir ctf-work --id <cid> --finding-idx 0 --verdict reproduced --evidence "replay matched"

# 5) 冷热分层交接快照（0 confirmed 且 >=3 ruled_out 或 >=3 potential 时自动置 stall_detected=true 并给出 5 维破局框架）
python -I $CK case handoff --dir ctf-work --id <cid>
```

- **DSH 原生协作**：已启用 `interrupt: true`（可使用 `interrupt_agent` 立即中止死循环或跑偏的子代理）；若开启 Team 模式，则可用原生 `team_task_create/list/get/update` 管理任务 DAG，与 `ctfkit.py case` 互补。
- **国产组件极速路径**：遇到 `ThinkPHP`、`Fastjson`、`Shiro`、`Nacos`、`JeecgBoot`、`RuoYi`、`Weaver/泛微`、`Seeyon/致远`、`Yonyou/用友`、`Kingdee/金蝶`、`Landray/蓝凌`、`Tongda/通达` 时，按 **指纹 → `cve` → `poc`（含负向避坑）→ `nuclei`** 四步验证，避免盲猜。


## 新增开源语料与上游技能同步记录（2026-12-26）

- **`ljagiello/ctf-skills`（MIT）**：本地上游快照 `dsh-ctf-solver-preset/skills/upstream/` 已同步至 commit `4d8e6e7807b56c1f2e2735afcff495e7aae7c9ab`（2026-12-24），新增 **`ctf-crypto/field-notes.md`**、**`ctf-forensics/field-notes.md`**、**`ctf-misc/field-notes.md`**，精简瘦身 3 份主 `SKILL.md`（节省约 40 KB 冗余正文），更新 17 份专题手册（含 `stego-advanced-2.md` PDF 增量修订与 C2PA、`encodings.md` BiDi 控制字符规则）。*注：跳过 `ctf-similar-search` 以遵守禁搜当届 WP 赛纪及无外部 Tavily 密钥约束。*
- **`ookini-kawaii/ctf-skills`（MIT）**：24 份文件（22 份七域中文专项手册 + `LICENSE` + `README.md`，共 392 KB）已入库 `<DSH_HOME>/offline-corpus\packs\ookini-ctf-skills\` 并建入统一 FTS5 索引（`docs_total=22847`，`offline_packs=221`）；其独有的移动端入口已提炼为独立技能 `ctf-mobile`（与 `android-pentesting-tricks` 互补）。
