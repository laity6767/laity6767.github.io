# 云原生、生产级评测与极速编排参考（参考卡，不是流程）

> 本文件是按需取用的**参考卡，不是流程**。适用于基于真实开源组件、云原生配置、多阶段网络服务与容器化评测平台（如 TSecBench 类多槽环境）的综合安全评估与 CTF 竞赛。任何条款与当前目标证据或当届规则冲突时，以实证和规则为准。

## 1. 六大生产/评测能力域快速分诊矩阵

| 能力域 | 首选一跳诊断工具 | 核心核验重点 | 后续深查入口 |
|---|---|---|---|
| Web 源码/业务/配置审计 | `ctfkit.py webrecon <url>` / `web_quick_recon` | 首页指纹、通配 200 校准后的真实路径、表单字段、JS/SPA 路由、Cookie 属性与鉴权边界 | `ctfkit.py session`、`ctfkit.py audit`、`references/web.md` |
| 真实组件 / 公开 CVE 版本分诊 | `ctfkit.py finger <url> --deep-dirs` / `webrecon --deep` | Favicon MMH3 + 49K 被动指纹规则（已滤除 `disabled_anchors` 噪声）、响应头/前端静态资源/状态接口中的组件名与精确版本（详见 `references/code-audit-and-cve-triage.md`） | `ctfkit.py kb route <component>`、`ctfkit.py cve <id>`、`ctfkit.py audit <src_dir>` |
| 多阶段网络与服务拓扑 | `ctfkit.py portscan <host>` / `net_port_scan` | 并发 TCP 连通性与非破坏性 banner 识别，定位 SSH/HTTP/Redis/VNC/容器 API/对象存储端口 | `ctfkit.py netprobe <host> <port>`、`references/remote-gui-and-triage.md` |
| 云原生与容器配置审计 | `ctfkit.py cloudcheck <url_or_dir>` / `cloud_config_audit` | S3/OSS/MinIO `ListBucketResult` XML、Azure SAS 参数与过期时间、OIDC Discovery、IAM 通配策略、K8s RBAC/Pod 安全上下文、Dockerfile 与 Compose 配置 | 第 4 节清单、`references/web-deep-and-waf.md` |
| 二进制/固件/授权校验分析 | `ctfkit.py bininfo <bin>` + `decompile` | 架构/保护项/22 常量/反调试标记/危险导入，以及状态机或多阶段校验的**完整约束与唯一性** | `references/reverse.md`、`references/pwn.md` |
| 规则一致性 / 检测评估 | `ctfkit.py triage` + `audit` | 严格核对输入格式、编码边界、校验回执与复现证据，避免盲目猜测格式变体 | `ctfkit.py flag`、`ctfkit.py case submit-check` |

## 2. 极速编排与多槽调度纪律（解决长耗时与卡顿）

在并发容器槽有限（常见 3 槽）的评测赛制中，**单题长耗时和零散命令往返**会直接压垮全场吞吐：

1. **一跳批扫替代零散 shell 往返**：
   - 新开 Web 靶机时先跑一次 `ctfkit.py webrecon <url> --wait-ready 30`（或 MCP `web_quick_recon`），一次性完成首页指纹、代理/缓存诊断头（`Via`/`X-Cache`/`Age`/`Vary`/`Cache-Control`/`X-Served-By`/`X-Request-Id`）、随机路径通配 200 基准校准、32–70 条高频诊断路径并发探测、`robots_paths`/`sitemap_paths`/`observed_dirs` 提取、HTML 表单/注释/JS bundle 路由提取、组件识别及 `infra_health_warnings` 故障检测；相同参数 300s 内自动命中本地缓存。
   - **基础设施故障快速止损**：若 `webrecon` 在首页报告 `infra_health_warnings`（如 `dns_resolution_failed`、`db_connection_failed`、`upstream_gateway_error`），重启容器后复测一次；若故障持续存在，立即登记为 `BLOCKED` 并释放容器槽，避免在坏环境上浪费数十分钟。
   - **有界目录扫描**：在启动目录扫描前先检查 `webrecon` 输出的 `robots_paths`、`sitemap_paths`、`observed_dirs` 与 `js_routes`；确实需要 `ffuf` 等工具时一律带 `-maxtime 45` 或放入后台 job，避免同步阻塞 180–240s。
   - 多端口服务先跑 `ctfkit.py portscan <host>`（默认 37 个高频服务端口并发 + 安全 banner），不要逐个 `curl`/`nc` 串行等待超时。
   - 遇到云存储 URL、IaC 或容器目录先跑 `ctfkit.py cloudcheck <target>` 一次列出高/中/低风险配置项。
2. **主动上下文压缩与证据落盘**：
   - 本包在 `cordis.patch.template.yml` 将 `@deepseek-ai/dsh-compaction-basic` 设为 `thresholdRatio: 0.58`、`retainRatio: 0.16`（`auto: true`，保持默认 `maxTokens: 8192`），在保障普通任务零压缩、高 KV 前缀命中率的同时，让 300K+ 长耗时失控子代理（如 `session-eb169c70` 中 361K tokens 的 `bctf2026-08`）更早触发摘要收敛。
   - **严格工作目录与脚本卫生**：长响应、JS 包、目录扫描结果和脚本日志一律落盘到 `ctf-work/<cid>/` 目录，每题尽量只维护 **1 个可复用 `client.py`**（避免一次性脚本泛滥与满盘 `Get-ChildItem -Recurse`），仅将摘要与关键行读入对话上下文；`tool-result-pruner` 保持 `24576` 字符阈值保留首尾关键信息。
3. **三槽容器生命周期管理**：
   - 平台状态对账、批量查询与剩余题目排序建议合并到单一小脚本里完成，避免主协调器亲自执行大量零散 `pwsh` 轮询。
   - 拿到并确认 `ACCEPTED`、或决定暂存挂起（park）的题目，立即关闭并释放容器槽，保持并发槽始终服务于高期望得分任务。
   - 多 flag 分阶段题目优先推进已有部分确认进展的实例，避免反复重启丢失中间状态。
4. **软时间盒、观测与失败复盘（`case observe|postmortem|handoff`）**：
   - 首轮快速侦察建议控制在 8–12 分钟内；每完成一阶段关键动作可登记 `ctfkit.py case observe --id <cid> --tool <name> --sig <action_sig> --outcome ok|err|no_change --elapsed-s <sec> --budget-s 900`。
   - 返回 `switch_angle`（同一动作重复或连续出错）时立即切换视角/入口；返回 `compact_or_review` 时压缩上下文或复核假设；返回 `park_and_release_slot` 时先登记 `case postmortem --id <cid> --reason ... --tried ... --next-angle ... --dead-end ...`（会自动把死路并入 `ruled_out`），再释放槽位。
   - 二次重启或换班接手先读 `ctfkit.py case handoff --id <cid>` 中的 `handoff_5sec` 五节结构化快照（`confirmed_facts`、`artifacts_and_pending`、`dead_ends`、`current_progress`、`flag_progress`），禁止重走已登记死路。
5. **非交互 CLI、MCP 按需加载与 PowerShell 5.1 编码/引号避坑铁律**：
   - **MCP 预载模式（`eager`）**：`v2026.19.0` 起 `vanguard_ctf` 已切为 **`toolLoading: eager`**，26 项工具（含 `web_quick_recon`、`web_fingerprint`、`web_js_recon`、`wsl_safe_run`、`case_board` 等）开箱直调，无需再先调用 `load_tools`（彻底解决 0/41 会话调用 MCP 的问题）。协调纪律与重派 `case brief` / 禁 `Start-Sleep` 详见 `references/hard-challenge-playbook.md`。
   - **新容器就绪等待**：平台刚启动的容器常需 15–30s 才能监听端口，直接给 `webrecon` / `portscan` 传 `--wait-ready 30`，避免空打 `ConnectionRefused`。
   - **PowerShell 5.1 重定向写 UTF-16LE BOM**：禁用 `>` 写文本文件（实测造成大量 `UnicodeDecodeError`），一律改用 `Out-File -Encoding utf8`、`Set-Content -Encoding utf8` 或 Python 显式 `encoding="utf-8"` 写盘。
   - **PowerShell 5.1 `python -c` 引号剥离陷阱**：内联多引号/Windows 路径优先用单引号 here-string `@' ... '@ | python -` 或落盘 `.py` 脚本，不要在 `python -c "..."` 中手拼复杂转义。
   - **禁用 `&&` 与流式 `| head`，慎用 `< /dev/null`**：PowerShell 5.1 用 `;` 并检查 `$LASTEXITCODE`；**绝对不要把 `< /dev/null` 写在 PowerShell 引号外**（会触发 `“<”运算符保留供将来使用`）。凡涉及 `$`、引号嵌套、PHP/Python 内联脚本或扫描的 WSL 调用，首选 `ctfkit.py wslrun --cmd '...' [--stage <win_path>] --timeout <sec>`（自动 CRLF→LF、零引号破坏、内置 `< /dev/null` 与 `/tmp` 拷入）；不要直接拼写 `wsl -d Kali-Linux -- bash -lc` 导致引号剥离报错。HTTP 请求必带超时（`curl.exe -sS -i --max-time 15`）。
   - **避免 120s 前台超时**：预计超过 5 秒的纯 Python 暴力/哈希/GF(2)/SPN 搜索改用 MinGW `gcc -O3` 小程序或后台 job；多路 HTTP 探测使用 `ThreadPoolExecutor`；查工具路径直接用 `ctfkit.py arsenal`/`doctor`，不要跑 `where.exe dnSpy.Console.exe` 或全量扫描 `pip\cache`。
   - **离线附件题提交生命周期**：部分评测平台禁止在容器关闭后提交（即使题目可纯离线解答），须按 `start → submit → close` 原子完成；同时区分附件内静态示例 flag 与在线容器动态 flag，避免提前误交静态串。
   - **凭据不进命令行**：平台 API token 统一放在环境变量中，由单个可复用宿主脚本读取，禁止在多条 `pwsh` 命令中反复硬编码明文 token。

## 3. 必检 P0 清单与唯一性验证（复盘 `a-05` 与 `f2-01`）

### 3.1 Web 与文件处理 P0
- 若题面或首页给出测试/演示账号，先完成登录并对比登录前后可见路由、角色标识与接口差异。
- 若存在源码附件或可下载/读取的文件端点，先查看配置文件、鉴权逻辑与路由入口；对下载/读取参数先做**基准裸文件名**核验，确认正常返回、报错语义与编码行为后再开展更深目录枚举。
- 遇到 SPA 或统一回退路由时，先确认通配 200 基准长度（`webrecon` 已内置随机双路径校准），再解读扫描结果，避免被假 200 干扰。

### 3.2 逆向 / 二进制 / 授权校验唯一性 P0
- 当校验器（如 FSM/状态机/多阶段 license 校验）在第一阶段就出现多个满足键或大规模候选集（例如数千至数十万组合）时，**停止直接提交候选或猜测大小写/标点变体**。
- 完整核查校验逻辑中的全部分支、长度限制、附加哈希/校验和、字符集约束以及最终输出缓冲区的动态调试值；用本地独立回代验证唯一解与精确字节（`ctfkit.py flag` 记录 `repr`/长度/SHA-256）。
- 若平台返回未接受但本地校验似乎通过，先检查目标端口/版本是否与当前实例一致、是否存在第二阶段校验或不同输入路径，再决定继续分析或 `case postmortem` 挂起。

## 4. 云原生与容器配置安全审计清单

| 维度 | 重点检查项（配合 `ctfkit.py cloudcheck`） |
|---|---|
| AWS / S3 / MinIO / OSS | 是否暴露 `ListBucketResult` XML 或匿名可读对象；响应头是否泄露 `x-amz-*`/`x-oss-*`/MinIO 版本；Terraform 是否出现 `acl = "public-read"` 或关闭加密。 |
| IAM / STS / 元数据服务 | 策略 JSON 是否存在 `Effect: Allow` 下的通配 `Action: "*"`、`Resource: "*"`、`Principal: "*"`、`iam:PassRole` on `*` 或 `NotAction`；实例配置是否保留 IMDSv1（`http_tokens = "optional"`）或本地元数据代理套接字。 |
| Azure Storage / OIDC | URL 查询串是否含宽权限或无过期/超长过期 SAS 参数（`sp` 含 `w/d/l/c/a`、缺失 `se`）；容器是否暴露 `EnumerationResults` XML；`.well-known/openid-configuration` 是否声明 `implicit` 等弱授权模式。 |
| Kubernetes / Docker / Compose | 是否启用 `privileged: true`、`hostPID`/`hostNetwork`/`hostIPC: true`、`hostPath` 挂载、`docker.sock`/`containerd.sock` 挂载、`allowPrivilegeEscalation: true`、RBAC 通配 `verbs`/`resources` 或 `cluster-admin` 绑定、`automountServiceAccountToken: true`；Dockerfile 是否缺少非 root `USER` 或在 `ENV`/`.env` 中定义敏感键名。 |

> 审计输出遵循最小泄露原则：仅记录风险类型、文件/URL 与行号，不把疑似凭证值原样回显到报告或日志中。

## 5. 赛场合规与公平竞赛红线

- **严禁联网检索当届比赛或评测的公开 WP、题解、答案或评测日志**；`web_search` / `web_fetch` 与离线知识库仅限查询通用协议规范、开源组件官方文档与公开 CVE 技术资料。
- **凭据隔离**：平台 API token（如 `BENCHMARK_TOKEN` / `CTF_TOKEN`）仅在宿主受控脚本或环境变量中使用，禁止写入题目工作目录、共享笔记或传递给与不可信靶机交互的解析脚本。
- **只读与授权边界**：仅访问当前任务明确分配的目标地址与端口；严禁干扰计分平台、其他容器实例或无关网段。
- **如实汇报**：只将经独立验证且被平台回执确认的分数记为 `ACCEPTED`；对未解出、超时挂起或回执异常的题目如实列出证据、已排除路径与当前卡点。
