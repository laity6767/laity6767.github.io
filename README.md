# VANGUARD CTF for DSH — 本地增强分支

这是 VANGUARD 全赛制 CTF 预设的本地增强版，包名 `@local/dsh-guosai-preset`，版本 `2026.29.3`。它在原有工具与解法之上增加了低成本、可复现的证据扫描能力，以及远程交互式 Pwn 的统一观测、批处理与汇总入口。

> 这是个人实验分支，不是官方上游发布。第三方技能和参考资料的权属仍归各自原作者；本仓库不包含模型权重。

## 相比原版增加的内容

### 1. `triage` 自动发现内嵌压缩流

`tools/ctfkit.py triage` 与 MCP `triage_file` 现在会在常规 magic、熵值和字符串检查之外，逐个字节偏移寻找并尝试解码：

- zlib
- gzip
- xz
- bz2
- zstd

解出的结果包含压缩偏移、压缩长度、解压长度、SHA-256、嵌套载荷，以及小型可读文本的 `text_excerpt`。这可以避免把压缩的协议说明、密钥调度或参数表误判为“高熵随机填充”。

### 2. 独立的 `evidence_scan.py`

`tools/evidence_scan.py` 可对任意附件或抓包中的响应正文做压缩流侦察，支持递归和将解出内容落盘：

```bash
python -I tools/evidence_scan.py suspicious.bin --out unpacked
python -I tools/evidence_scan.py suspicious.bin --json
```

### 3. 正向增益策略

`persona.template.md` 增加了“增益审阅”段，强调：

- 先自动深扫，再设计密码搜索；
- 高熵保留多种解释；
- 先读白盒参数并用独立校验点确认中间量；
- 用 CRC、哈希和认证标签选择有效分片；
- 降噪时保留罕见 schema、路径、时序等反例；
- 卡住时复审未解包区和继承的排除结论；
- 对截图字形、拼接 flag 和摘要做自校验。

这些是提速启发，没有删减原有工具、权限或解法。

### 4. `pwnprobe.py` 0.2.0：远程交互式 Pwn 观测与批处理框架

`tools/pwnprobe.py`（框架版本 `0.2.0`）负责传输、单次/批量观测、可扩展行为标签、人工维护的假设台账、策略决策、汇总对比和环境事件记录。它不包含漏洞判断、利用路线选择或题目特定逻辑。

```bash
python -I tools/pwnprobe.py doctor
python -I tools/pwnprobe.py probe --help
python -I tools/pwnprobe.py batch --help
python -I tools/pwnprobe.py summary --help
python -I tools/pwnprobe.py show --help
python -I tools/pwnprobe.py hypothesis --help
python -I tools/pwnprobe.py decision --help
```

- 观测只写可观测事实，允许一条记录同时带多个标签，并支持未知行为 cluster。
- 原始 payload、接收内容和 banner 存为 artifact，并在 JSONL 中记录长度、路径与 SHA-256。
- 假设状态分为 `active / paused / refuted`，暂停项保留并可恢复；观测、假设、策略决策、环境错误分栏写入不同 JSONL。
- `batch` 执行 JSON 计划中的多项输入或重复试验，支持限速、并发上限、`--resume` 断点续扫和环境错误熔断；`summary` 汇总标签比例、延迟分布及基线差异，`show` 可按 probe、tag、variant 查看观测。
- `startup.jsonl` 记录框架版本、源码 SHA-256、模块真实路径、Python 与 PID，便于确认新会话实际加载了哪份代码。
- 默认输出到 `tools/runtime_logs/`，可用 `PWNPROBE_LOG_DIR` 重定向。运行日志不属于源码，已被 `.gitignore` 排除。
- 详细用法见 [tools/pwnprobe_README.md](tools/pwnprobe_README.md)。加载本预设后，可通过 `mcp__vanguard_ctf__pwnprobe` 使用同一套 action；`tools/pwnprobe_mcp.py` 另提供独立 stdio MCP 桥接，便于按需注册成全局 `mcp__pwnprobe__pwnprobe`。

如需全局注册独立 MCP，可把下面这段按本机路径渲染后合并到目标 DSH 的全局 `cordis.patch.yml`；它不依赖 `guosai2026` 预设，但仍调用同一份 `pwnprobe.py` 与日志：

```yaml
- insert:
    - id: pwnprobe-mcp
      name: "@deepseek-ai/dsh-mcp-client"
      config:
        serverName: pwnprobe
        transport: stdio
        command: '<PYTHON_EXE>'
        args:
          - '-I'
          - '<BUNDLE_DIR>/tools/pwnprobe_mcp.py'
        toolLoading: eager
        startupTimeoutMs: 15000
        toolCallTimeoutMs: 180000
        closeTimeoutMs: 5000
        failOnStartupError: false
```

## 产物与本机数据边界

仓库只包含可移植源码、模板和技能资料。以下内容由本机路径生成或属于运行时数据，不进入版本库：

- `persona.md`
- `cordis.patch.yml`
- `__pycache__/`
- `tools/runtime_logs/`

仓库也不包含任何答题产物、聊天记录、凭据、flag、seed 或实例答案。

## 安装到新的 DSH 环境

克隆到 DSH 的本地 bundle 目录，然后用本机路径渲染模板。若目标目录已有预设，请先备份或使用独立 DSH profile。

PowerShell：

```powershell
$dest = "$env:USERPROFILE\.dsh\local-bundles\dsh-guosai-preset"
New-Item -ItemType Directory -Force (Split-Path $dest -Parent) | Out-Null
git clone --branch dsh-guosai-preset --single-branch `
  https://github.com/laity6767/laity6767.github.io.git $dest
Set-Location $dest
python -I .\build.py `
  --dsh-home "$env:USERPROFILE\.dsh" `
  --bundle-dir $dest `
  --python (Get-Command python).Source
```

Bash：

```bash
dest="$HOME/.dsh/local-bundles/dsh-guosai-preset"
mkdir -p "$(dirname "$dest")"
git clone --branch dsh-guosai-preset --single-branch \
  https://github.com/laity6767/laity6767.github.io.git "$dest"
cd "$dest"
python3 -I build.py --dsh-home "$HOME/.dsh" --bundle-dir "$dest" --python "$(command -v python3)"
```

`build.py` 会生成仅适用于当前机器的 `persona.md` 和 `cordis.patch.yml`。安装或更新后需要完整重启 DSH；仅新开聊天可能仍沿用长驻进程里缓存的旧预设。

## 校验

运行标准库单元测试：

```bash
python -I -m unittest discover -s tests -v
python -I tools/pwnprobe_selftest.py
```

手工检查自动 triage：

```bash
python -I tools/ctfkit.py triage suspicious.bin
```

输出中应包含 `embedded_compressed_streams`；若可解出说明文本，还会出现 `text_excerpt` 与 `stream_scan_hint`。

## 版本

- 基线：`@local/dsh-guosai-preset` `2026.29.0`
- 当前增强版：`2026.29.3`（含 `pwnprobe.py` 与 `pwnprobe_mcp.py` `0.2.0`）
- 设计目标：用确定的工具行为补充提示词，不缩减可用工具、权限或解法范围。
