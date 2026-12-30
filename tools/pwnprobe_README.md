# pwnprobe 0.2.0 / MCP bridge 0.3.0

`pwnprobe.py` 是通用的远程交互观测与批处理框架。它只负责：

- 连接、TLS、发送、超时读取、EOF 与存活检查点；
- 生成可观测标签、多标签记录、未知 cluster；
- 将 payload、响应、Banner 落盘并记录 SHA-256；
- 分栏保存观测、假设、策略决策、环境事件、批处理记录；
- 执行有界批量计划、断点续扫、限速、并发上限和环境错误熔断；
- 汇总一个 run 的标签比例、延迟分布、环境错误和与基线 run 的标签差异。

它不包含漏洞判断、利用路线选择或题目特定逻辑。

## 命令

```text
doctor    报告版本、源码哈希、模块路径、日志路径
probe     执行一次输入并追加一条观测
batch     执行 JSON 计划中的多项输入/重复试验
summary   汇总一个 run；可用 --baseline-run-id 对比另一个 run
show      查看一个 run 的观测，可按 probe-id、tag、variant 过滤
hypothesis add|list  假设台账
decision  追加策略决策记录
```

## MCP 入口

全局 `cordis.patch.yml` 已加载 `pwnprobe` MCP server，所有 DSH profile 都可以直接调用：

```text
mcp__pwnprobe__pwnprobe(action="doctor" | "probe" | "batch" | "summary" | "show" | "hypothesis_add" | "hypothesis_list" | "decision", ...)
```

桌面 guosai preset 还保留 `mcp__vanguard_ctf__pwnprobe`，参数相同。两者与 CLI 调用同一个全局 `pwnprobe.py`，共享日志与版本核验。MCP 是推荐入口；其他脚本和手写方案仍可使用。

MCP bridge 0.3.0 在同一 server 下还提供三个可选工具：

```text
mcp__pwnprobe__pwn_session  connect / send / recv / close / list
mcp__pwnprobe__pwn_task     begin / status / update / finish / list
mcp__pwnprobe__pwn_critic   audit（观测、session 事件、批量计划）
```

- `pwn_session` 在 MCP 进程内保持一条 TCP/TLS 连接，支持同一连接多轮收发；事件写入 `runtime_logs/session_events.jsonl`，payload/响应/Banner 存到 `artifacts/sessions/<session_id>/` 并带 SHA-256。
- `pwn_task` 记录目标、run_id、阶段、备注、blockers、时间与探测预算；它是辅助记录，不限制假设或路线。
- `pwn_critic` 是确定性审计器：对日志和计划检查统一填充枚举、无 marker 候选扫描、缺失假设 provenance、环境错误、重复无新标签批次和预算超限等模式；它只报告风险，不选择利用路线，也不替代模型推理。
- 以上工具都是可选增强项；直接脚本和其他方法仍允许。状态连接的生命周期等于当前 MCP 服务进程；服务重启会关闭旧连接，但持久日志和 artifact 保留。

## 批处理计划

计划文件为 JSON 对象或数组。对象可包含 `defaults` 和 `items`。每个 item 需要恰好一个 `payload_hex` 或 `payload_file`；相对 `payload_file` 相对于计划文件目录解析。

```json
{
  "defaults": {
    "hypothesis_id": "H1",
    "variant": "control",
    "repeats": 3
  },
  "items": [
    {"label": "input-a", "payload_hex": "41"},
    {
      "label": "input-b",
      "payload_file": "input_b.bin",
      "variant": "candidate",
      "repeats": 3,
      "marker_hex": "4d41524b"
    }
  ]
}
```

可选字段：`hypothesis_id`、`variant`、`repeats`、`label`、`marker_hex`。命令行 `--hypothesis-id` 会覆盖计划中的假设 ID。

## 批处理与续扫

```powershell
python -I pwnprobe.py batch `
  --host HOST --port PORT --insecure-tls `
  --plan plan.json --run-id exp-01 `
  --concurrency 1 --delay-ms 50 `
  --max-duration-s 600 --summary-out exp-01.json

python -I pwnprobe.py batch ... --run-id exp-01 --resume
python -I pwnprobe.py summary --run-id exp-01 --baseline-run-id baseline-01
python -I pwnprobe.py show --run-id exp-01 --tag output_plain_null --limit 5
```

- `--concurrency` 默认 `1`，最大 `16`；`--delay-ms` 是每个 worker 完成一次探测后的等待时间。
- 默认遇到 `environment_error` 立即停止提交新任务（`--continue-on-env-error` 可显式关闭熔断）。
- `--resume` 在同一 `run_id` 下跳过已记录的 `item_key`；前提是使用相同计划。
- `batch` 的 stdout 只输出批处理摘要与 run 汇总，不逐条打印大响应；原始记录仍完整写入 `observations.jsonl`。
- 每条完成观测都会立即追加到 `observations.jsonl`；长批次在后台运行时，可查看该文件或 `artifacts/<run_id>/` 判断实时进度。
- 失败或中断时已完成观测不会丢失，重跑同一计划并加 `--resume` 即可继续。

## 版本核验

```powershell
python -I pwnprobe.py doctor
Get-Content runtime_logs\startup.jsonl -Tail 3
```

`startup.jsonl` 记录实际解释器、模块真实路径、PID、启动时间和源码 SHA-256。新会话是否加载新版本，以这些运行记录为准。
