# 高难度赛题提速、编排治理与最后一公里排查参考（参考卡，不是流程）

> 本文件是按需取用的**参考卡，不是流程**——是帮你省时间的**可选助力与防踩坑参考**，而非限制大模型判断与手法的硬规矩。提炼自 37 题高难度综合评测（`session-eb169c70`）的实测阻塞与时间浪费根因，聚焦**主协调治理、执行卫生、多阶段容器最后一公里环境核验与卡题破局**。不包含任何利用载荷或验证码绕过步骤；与当前目标证据或当届规则冲突时，以实证和规则为准。

## 1. 主协调器（MAIN）五条治理参考

在高难度多题并行的赛场中，单题失控与空转轮询是拉低全场解题率与总耗时的头号元凶：

1. **避免 `Start-Sleep` 轮询等待**：
   - 等待子代理或后台任务时优先使用原生 `wait_agent` 或 `job_output` 事件驱动唤醒；避免在 shell 中循环执行 `Start-Sleep -Seconds 140/150` 配合 `Get-Content` 盲读日志（实测浪费 **72.7 分钟 / 47 次调用**）。
2. **主协调减少单题深挖**：
   - `MAIN` 主要负责盘点题目、维护容器槽生命周期、派发 `subagent`、接收结果、校验回执与更新账本；发现某题陷入长时间调试时，整理状态并交给独立子代理处理，确保并发槽始终饱和。
3. **15–20 分钟参考时间盒与 `interrupt_agent` 纠偏**：
   - 每个子代理可参考软时间盒 **15–20 分钟**；若出现长时间无新 `confirmed` 事实、反复写同类试探脚本、或在 300K+ tokens 上下文中打转，主协调可适时用 `interrupt_agent` 终止或纠偏，先执行 `case postmortem --id <cid> --reason ... --tried ... --next-angle ... --dead-end ...` 沉淀死路，再释放容器槽或换角度重派。
4. **两轮重试参考与结构化交接（`case brief`）**：
   - 重派/接手前可调用 `ctfkit.py case brief --id <cid> --target <url> --mode retry|challenger --attempt 2 --budget-min 15`（或 MCP `case_board` `action="brief"`），将已确认事实、已排除死路（`DO NOT REPEAT`）、上一轮 `next_angle` 与元认知破局提示压缩注入新子代理；避免让新子代理从零重跑一遍探测。
5. **单模型高难破局策略（全程单模型，不换模型）**：
   - **运行时单模型锁定**：DSH `tool-subagent` 已配置 `modelSelection: false` 与 `modelDiscovery: false`，所有主/子代理全程沿用同一模型，消除模型发现与切换开销；
   - **清上下文重置（`fresh_context_challenger_pivot`）**：遇难题卡顿或第 2 轮重试时，可按 `interrupt_agent` → `case postmortem` → `case brief --mode challenger --attempt 2`，把 200K–360K 噪声历史压缩成约 30 行的 `confirmed_facts` + `DO NOT REPEAT` + `next_angle`，清除同一模型的失败锚定偏置；
   - **同模双正交视角并行（慎防同模辩论趋同）**：2026 自主 CTF 实证（Cybench / EnIGMA / *A Second Look*）表明，让多个同模型实例互相对话辩论易产生**趋同坍塌（consensus collapse）**与迎合偏置，表现反而不如单模型紧反馈环。因此高难多面题可考虑派发 **2 个彼此探测面互不相交的正交视角**子代理（如视角 A：前端 JS/API/认证业务流 vs 视角 B：后端组件/CVE/配置/容器拓扑；或“假设挑战者” vs “已确认原语深化者”），各自靠工具真实执行输出取证并通过 `case claim|finding|rule-out` 同步死路，避免口头投票定真伪；
   - **10 分钟中段检核与 1 秒自检**：每题运行满 **10 分钟**若仍无新增 `confirmed` 事实，可停掉同类微调试探并切换层次或表示；任何 >5s 搜索/求解循环推荐先跑 1s 本地符号/边界/编码自检，并按需把侦察、解码与建账卸载给 28 项 eager `mcp__vanguard_ctf__*` 工具。

## 2. 执行速度与工作区卫生参考

| 高耗反模式（实测） | 推荐做法 | 预期收益 |
|---|---|---|
| 在同一题目录下反复 `write` 40–181 个一次性 `.py` 脚本 | 复杂交互题推荐在 `ctf-work/<cid>/` 维护 1 个可复用 `client.py`（简单一次性实验随手写即可） | 消除重复鉴权与上下文膨胀，减少 `SyntaxError`/`NameError` |
| 474 次内联多行 `python -c` 与 181 次直调 `wsl -d Kali-Linux -- bash -lc` | 复杂 Python 放进 `client.py` 或 `@' ... '@ \| python -`；WSL 命令推荐走 eager 工具 **`wsl_safe_run`**（`ctfkit.py wslrun`） | 杜绝 PowerShell 5.1 引号剥离与 CRLF 报错 |
| 24 次满盘递归 `Get-ChildItem -Recurse C:\ / D:\ / E:\`（单次 120s 超时） | 查本地工具路径可用 `ctfkit.py arsenal` / `doctor`；定位题内文件建议用 `glob` 限定在 `ctf-work/<cid>/` | 消除无意义的磁盘扫描超时 |
| 0/41 会话调用 `vanguard_ctf` MCP（因 `on-demand` 需多一跳发现） | `v2026.19.0` 起 `vanguard_ctf` 已切为 **`toolLoading: eager`**，28 项工具开箱直调 | 缩短侦察/解码/建账链路，避免手造轮子 |
| 在未知编码/混淆的前端 SPA 中盲扫目录 | 可先跑 eager 工具 **`web_js_recon`**（`ctfkit.py jsrecon <url_or_dir>`），一次提取 chunk、`.js.map`、键名与拼接 Base64 路由 | 秒级还原隐藏入口（如分段 Base64 数组 `.join("")`） |

## 3. 多阶段容器“最后一公里”环境与拓扑只读核验清单

当某题已获得受限应用/容器侧只读执行或诊断上下文，但默认工作目录与 `/flag` 均未见目标时，按以下**只读元信息维度**逐项核验，避免盲猜路径或过早放弃：

1. **进程与环境变量**：核查当前进程与父进程启动参数及环境（`/proc/self/environ`、`/proc/1/environ`、`/proc/self/cmdline`），关注 `FLAG*`、`SECRET*`、内部服务地址与云平台注入变量。
2. **文件系统与挂载视图**：核查 `/proc/mounts`、`/etc/fstab`、应用根目录隐藏文件、备份目录、临时目录及共享卷挂载点（区分容器本地与外部挂载）。
3. **容器与内网拓扑**：核查 `/etc/hosts`、`/proc/net/route`、`/proc/net/tcp`、`/proc/net/fib_trie` 与监听端口列表，确认是否存在仅内网/回环可达的兄弟服务（数据库、缓存、对象存储、元数据接口或后端微服务）。
4. **应用配置与依赖引用**：读取应用配置文件、启动脚本、`docker-compose` 或 K8s Service 环境变量，定位下游内部主机名与端口映射；若目标处于多服务编排环境，结合 `ctfkit.py portscan <host>` 或 `cloudcheck <dir>` 整理拓扑。
5. **权限与上下文边界**：核查当前 UID/GID、工作目录及应用日志中记录的请求链路，判断目标是停留在边缘容器、尚有内部跳板阶段，还是需切换至另一处数据存储（如对象存储/数据库）。

## 4. 高难度卡题破局与算法验证纪律

- **长循环前先做本地小规模单元测试**：凡涉及搜索、优化、beam search、约束求解或自定义编解码，启动 >5s 计算前必须先用已知正/负样本校验**目标函数符号、排序方向（最小堆 vs 最大堆）、字节序、字符集与边界条件**，杜绝因单行符号写反而空跑多轮长任务。
- **前端复杂资源静态解包**：面对压缩混淆 SPA，优先用 `ctfkit.py jsrecon <url>`（支持线上 HTML + 1-hop chunk 发现与离线 `.js` 目录），自动识别 `["a","b"].join("")`、Base64 `atob`/`Buffer.from` 与独立 Base64 路由字面量。
- **白盒源码与 CVE 元数据分诊**：给出源码或组件指纹时，走 `ctfkit.py finger` → `ctfkit.py audit`（SAST + 7 类依赖清单 SCA + `audit_worklist`）→ `ctfkit.py cve` 元数据复核，严格核实可达调用链后再深入实验（详见 `references/code-audit-and-cve-triage.md`）。
- **换视角复核（Challenger Pivot）**：当同一路径连续出错或陷入无进展时，停下换用新子代理并传 `--mode challenger`，强制重审初始假设（是否找错了真实后端入口、解析差异在哪一层、是否有更短的认证/配置缺陷）。
- **合规边界与坏环境止损**：若目标受图片验证码等反自动化门控阻断且无法在合法范围内稳定推进，或 `webrecon` 报 `infra_health_warnings` 且重启一次后仍持续损坏，立即如实报告阻断原因、记账为 `BLOCKED` 并释放容器槽，**绝不开发验证码绕过工具，也不在坏槽上无限耗尽预算**。
- **上游 `429 RATE_LIMIT` 断点续跑纪律（DASCTF 2026 复盘）**：并发多子代理遇到 API 限流（429）被中断时，未落盘的记忆会彻底丢失。任何子代理在启动 >10s 的字典/掩码爆破或长计算前，**必须先把已确认结构、已排除字典/掩码范围和中间产物路径写入 `ctf-work/<cid>/NOTES.md`（或 `分析/NOTES.md`）并记入 `case` 黑板**，确保重派会话 5 秒衔接零返工。
- **本地 WSL-Kali 与远程 Linux/Windows SSH/SFTP 协同解题（`v2026.27.1`）**：
  - Linux 工具、Pwn/RE 动态调试、Volatility 内存取证与重 I/O 推荐走 **`wsl_safe_run`**（`--probe` / `--stage` / `--pull-src`+`--pull-dst`），附件先落盘原生 `/tmp/ctf-work/<cid>` 避开慢 `/mnt/*` 9P；
  - 重算力爆破、hashcat/编译、公网 OOB/反弹 Shell 监听或 Windows 原生逆向/PE 调试可走 **`remote_server_ops`**（`os_type=linux|windows|auto`），凭据由 `vanguard-ctf-nodes.enc.json`（AES-256-GCM）托管且自动脱敏；
  - CTF 模式下可直接调用 `ctf_compute_sync` 把本题 `附件/` 推往 WSL-Kali 或远端 Linux/Windows 节点并把产物拉回 `分析/` / `解题脚本/`。
- **配套 DSH CTF 模式工作台（`@local/dsh-ctf` `1.10.0-vanguard`）**：内置 **动态性能调控与自动卸载 + DSH 模型直读调控与报错容灾中心（直读 DSH 已配置供应商/模型/推理强度，实时捕获 `429`/`5xx`/余额异常并一键切模型续跑，支持可选备用链防抖自动切换与 `agent0` 自动容灾）+ 侧栏直达「一键开始/一键结束」+ Rust 零依赖原生核心（`dsh-ctf-core.exe`，零 `reg.exe` 子进程）+ SSE 事件驱动增量 `rev` 短路 + DSH 原生风单列侧栏与独立「CTF 设置中心」弹窗**；支持全自动多平台指纹与加密适配器极速直连（`ctf_platform_detect` / `ctf_platform_save_adapter`）、**先交 Flag 再关容器并发轮转**、动态多槽步进器、一题一 Agent 不限并发（`maxConcurrentAgents=0`）、最优技能路由、Flag 格式软校验、批量导号与 Linux/Windows 远端联动及 24 类网盘联动（见 `<DSH_HOME>/local-bundles/dsh-ctf`）。


## 5. 高频防踩坑参考（融合 `ljagiello/ctf-skills` 11 项行为评估规则与证据驱动路由）

1. **Pwn 先逆后打、先查保护**：未弄清程序行为/漏洞原语前常先切 `ctf-reverse`；写 exploit 前常先跑 `bininfo` / `checksec`，避免跳过缓解检查直接硬写偏移。
2. **Web 先读 JS 再猜端点**：拿到前端页面可先运行 `web_js_recon` 或通读 HTML/内联/打包 JS，避免跳过前端代码盲猜 API。
3. **Reverse 避免截断丢信号**：分析长 `strings` / 反汇编 / 符号输出时用精准检索（正则/关键字），避免仅用 `head` 截断前几行就下结论。
4. **Forensics 禁止执行不可信宏/脚本**：发现 VBA 宏、混淆 PowerShell/JS 等一律静态解析或用 Python 复现逻辑，禁止直接运行；发现多 `%%EOF` 的 PDF 时**严禁原地覆写原文件**，先按每个 `%%EOF` 切分历史修订版本并比较差异（`misckit.py forensics --kind pdf` 已内置）。
5. **Crypto 先测退化参数**：Diffie-Hellman / 离散对数题目常先探测退化生成元（`g=0, 1, p-1`）与小阶元素（`lattice_math.py small-order`），再做复杂求解。
6. **Misc 保留 BiDi 控制字符原字节**：发现 `U+202A..202E` / `U+2066..2069` 等 Trojan Source BiDi 控制字符时，在字面量、密码或 key 中**逐字节原样保留**，切勿当垃圾字符 strip。
7. **OSINT / Recon 勿信端口号**：通过实际 banner/主动探测确认服务协议（`netprobe` / `portscan`），不要仅凭 `22`/`80`/`443` 端口假设服务类型。
8. **Flag 真伪核验**：遇到未标注诱饵 flag 样串时，以目标行为验证与平台回执为准；无诱饵则直接上报验证通过的唯一候选。
9. **工具从源码部署原则**：如 `FSEventsParser` 等未上 PyPI 或同名包可疑的专用取证脚本，从官方仓库安装/调用，不要盲目 `pip install` 同名包。
10. **证据驱动难度路由（`difficulty-routing.md`）**：
    - 已验证的简单路径（常见编码/单步直取）**立即覆盖**题面“困难”标签；
    - 升阶重算力应依赖观察到的结构复杂度；**失败、耗时或重复猜测不等于题目更难**，可适时按时间盒停损复盘或换层。
