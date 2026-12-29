# Web 安全：从边界到业务链、代理层与无文件

> 参考卡，不是流程：按题目证据取舍，可跳读，也可只取其中一段。

配合 `ctf-web`（大量技术条目）使用。本页给五类 Web 题的先后顺序、探针和止损线。

## 1. 先拿一条正常流量

0. **一跳批扫 + 被动指纹 + JS 静态解包 + P0 核验**：新 Web 靶机优先跑 `ctfkit.py webrecon <url> --wait-ready 30`（或 eager MCP `web_quick_recon`）一次完成指纹、Favicon MMH3 + 被动 49K 规则匹配、`js_sourcemaps`/`js_config_keys`、代理/缓存头（`Via`/`X-Cache`/`Age`/`Vary`/`Cache-Control`）、随机双路径通配 200 校准、`robots_paths`/`sitemap_paths`/`observed_dirs` 提取、表单/JS 路由提取、组件识别与 `infra_health_warnings` 故障检测（若首页报 DNS/DB/502-504 故障，重启复测一次仍坏即标记 `BLOCKED` 释槽）。遇到 SPA 或混淆前端立即补跑 **`ctfkit.py jsrecon <url_or_dir>`**（MCP `web_js_recon`）发现 1-hop chunk 并还原分段 Base64 数组 `.join("")` / `atob` 隐藏入口；需单独做组件识别或只读路径匹配时使用 **`ctfkit.py finger [url] [--deep-dirs]`**（MCP `web_fingerprint`）；组件到 CVE 元数据分诊与白盒 SAST+SCA 见 **`references/code-audit-and-cve-triage.md`**，高难度提速与最后一公里排查见 **`references/hard-challenge-playbook.md`**。需要补充目录枚举时优先走 `ctfkit.py wslrun` 并加 `-maxtime 45` 或放入后台 job。若题面提供测试账号先登录对比角色差异，涉及文件读取/下载参数先用基准裸文件名核验，源码优先读配置与鉴权文件。
1. **信息搜集**从一条正常流量开始：记下 URL、Host、端口、方法、状态码、`Server`/`Set-Cookie`/`X-Powered-By`、重定向链、静态资源版本；保存原始 headers/body 到 `artifacts/`。
2. 用浏览器/HTTP 客户端按正常用户路径走一遍：注册/登录 → 业务操作 → 读取结果。没有账号的题直接找公开入口与 JS 调用。
3. 查 `robots.txt`、`sitemap.xml`、`/.git/HEAD`、`/source`、`/api`、响应中 JS 的 endpoint、source map、注释与版本；用已给源码时优先读源码。
4. **先分形态**，再选工具：

| 形态 | 硬信号 | 主路线 |
|---|---|---|
| A 自研业务 | 无真实产品/版本；路由、字段、业务规则是题目主体 | 画路由/角色/状态机；认证授权、对象归属、输入 sink、竞争条件 |
| B 真实组件 | 产品名+版本有硬证据（响应头/静态资源版本/错误模板/依赖清单） | 查版本影响范围与已有 PoC，裁剪到题目；不把报错关键词当版本 |
| C 浏览器/bot | `/report`、`/visit`、管理员 bot、CSP/cookie 行为 | 先确认 bot 的 UA/IP/可达域；XSS/CSRF/缓存/CSP 绕过/登录 CSRF |
| D 代理/缓存/网关 | CDN、反向代理、多 Host、缓存头、HTTP/2 | 先建请求解析差异与缓存键模型，再走私/投毒/欺骗 |
| E 供应链/构建 | package/lock、CI、模板、镜像、发布流程 | 从入口依赖/构建步骤找可控输入；验证实际执行环境 |

**止损**：产品与版本没有硬证据，且先跑 `ctfkit.py cve "<指纹>"` / `ctfkit.py poc "<关键词>"` / `ctfkit.py nuclei "<组件>"`（≤2 次查询，详见 `references/offline-kb-and-arsenal.md`）都无命中 → 30 秒内转 A，不靠猜中间件版本反复碰 CVE。遇到 WAF/403 或需要 XSLT/SSI/LDAP/XPath/HPP/PHP 类型混淆/HTTP2 单包竞争/JDK 8u191+ JNDI/Env-Var RCE/SPA Mock 接口收割/四语言白盒快路，直接转 `references/web-deep-and-waf.md`。403 已到应用层（JSON/模板/具体业务报错）→ 猜隐藏字段超过约 5 分钟就转读源码/前端 bundle/调试入口。

## 2. 常见入口与证明信号

### 注入、执行与文件

- **SQLi**：先对单个参数做布尔/算术/时间差基线，区分 WAF 拦截与 SQL 报错、数据库方言、结果是否改变。UNION 列数/类型、盲注位提取、堆叠/文件读写的可用性要看驱动与权限。sqlmap 只在手工确认注入点后加速，不拿它当发现器。
- **命令执行（命令注入）/模板注入**：比较字面量、拼接、二次渲染与编码；命令题先用无副作用回显/时间信号证明执行，再做文件读；SSTI 先判模板家族（Jinja/Twig/FreeMarker/Velocity/SpEL/OGNL），用表达式求值证明，不把“同字面量回显”当模板执行。
- **文件上传**：分前端校验与后端落地；观察实际存储路径、随机名规则、解析器/框架谁处理扩展名。检查 MIME/魔数/双扩展/大小写/尾随点空格/解析截断/内容嗅探；已上传文件是否能被访问，能否被应用当代码/模板/配置执行。条件允许时优先读已有文件或写静态内容证明可控，再碰执行。
- **LFI/路径穿越/SSRF/XXE**：目标是扩大到文件读、内网服务或云元数据，但只在赛题给定环境中。SSRF 先确认回显/带外，再探协议与重定向限制；XXE 先确认 XML 解析与实体回显。
- **反序列化**：Java `rO0AB`/hessian、PHP `O:...`、Python pickle、.NET ViewState、Node `node-serialize`；先找可控输入和 gadget 路径，再构造最小 RCE/读文件链。不可信 pickle 永远不要直接 unpickle，用 `pickletools` 审。

### 认证、授权、会话

- 建角色×对象×动作矩阵。用普通用户 A 的会话访问另一用户 B 的对象、修改请求中的 uid/role/tenant/price 等；**越权是服务端实际返回了 B 的数据或执行了越权动作**，不是仅变化一个前端字段。
- JWT：先用 `ctfkit.py jwt <token>` 解 header/payload 并扫常见风险；测签名校验是否被跳过、算法混淆、`alg:none`、`kid` 路径/注入、`jku`/`x5u` 可控、密钥弱口令；不能仅凭 base64 可解就判漏洞。
- Cookie/session：固定、可预测、绝对过期/刷新、跨子域 cookie tossing、SameSite、会话失效；直接用 **`ctfkit.py session <blob> [--secret S] [--salt SALT] [--wordlist W]`** 离线解码并验证 Flask `itsdangerous`（兼容 `.eJ...` zlib 压缩）/ **Django signed_cookies（`TimestampSigner`/`Signer`、`.eJ...` zlib、SHA-256/SHA-1，默认尝试 `django.contrib.sessions.backends.signed_cookies` 与 `django.http.cookies`，支持 `--salt` 指定自定义盐或 cookie 名）** / PHP `serialize()` / Java `aced0005`/`rO0AB` / JWT（亦可通过 MCP `web_session_audit` 调用）；不要把用户可控 Cookie 被反序列化/签名的前提漏掉。
- 逻辑：状态机跳步、负数/溢出/NaN、优惠券/积分/支付、验证码可重放、密码重置 token 绑定、批量接口绕过限速。每个状态转换问“服务端从哪里读旧状态，哪里能由我控制”。

### 缓存、代理与协议层

- **缓存投毒**：先识别缓存键（path/query/host/cookie/语言/扩展名）与响应是否被共享缓存。固定无害值作唯一回显设计实验：每次只变一个未键控输入（如 `X-Forwarded-Host`、`X-Proxy-Path`、CORS `Vary` 覆盖、转发头、参数解析差异），确认同一 URL 的后续匿名请求拿到注入响应；不要仅凭 `X-Cache` 就宣称投毒。
- **缓存欺骗（WCD）**：测试静态扩展/路径分隔符（`;`、`%0a`、`/a.css/`）是否让私有动态页被代理/CDN 误判为公共静态资源缓存，再用未授权请求或诱使管理员 Bot 访问确认真能取到私有内容。
- **请求走私**：需要前端/后端对边界（`Content-Length`、`Transfer-Encoding`、`\r\n` 变体、H2→H1 降级、Hop-by-Hop `Connection: Transfer-Encoding` 或 `Connection: close, X-User` 剥离鉴权头）理解不一致。先以无攻击的 desync 探针观察响应分流/超时，再用单包双请求证明；只对题目代理环境。不要把偶发超时当走私成功。
- 其他代理差：Host 路由、路径穿越 `/..;/`、重复头、畸形 chunk、HTTP/2 pseudo-header；每个都要求“请求到达了错误后端/被错误解释”的可复现响应。

### 真实组件、供应链与无文件

- **组件与中间件 CVE**：版本先由不可伪造证据确定（依赖锁文件、构建元数据、具体静态资源 hash 等），再查公告、补丁 diff 与 PoC。关注近年高危路由/代理缺陷：如 Next.js 中间件绕过 `CVE-2025-29927`（`x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware` / `pages/_middleware`）、Traefik `CVE-2024-45410`、Hop-by-Hop 走私 `CVE-2026-26365`、OPTIONS+Body 走私 `CVE-2025-54142`。确认前置条件并按题目裁剪，不把 n-day 当万能。
- **供应链安全**：查看 package name 是否近似/拼写错误、安装脚本 `preinstall/postinstall`、锁文件来源、可写 registry/git 依赖、CI 变量与 token 的使用范围；若题给发布流水线，追踪“我的可控输入在哪一步被用谁的权限执行”。原型链/依赖混淆需要最终可控数据流到敏感 sink。
- **无文件攻击与内存马**：只读文件系统或写盘被拦时直接走内存执行：Java 注册 Tomcat/Spring Filter 或 Interceptor 内存马（表达式/反序列化/JNDI 触发），Node.js 篡改 Express 路由表或原型链到 `child_process`，PHP include 临时文件/内存流，Python 模板/`ctypes` 调 `libc`、`pickle`。先证明阻塞点（写盘权限不足），若直接 RCE 已足够读 flag，不做多余持久化。

## 3. 给了源码怎么读

按“入口 → 数据流 → sink → 权限”读，必要函数才展开（可先跑 **`ctfkit.py audit <src_dir> [--max-files 400]`** 抽取多框架路由、14 类高信号 sink/防御标签、7 类依赖清单与只读 `cve.db` 关联提示，以及按优先级排序的 `audit_worklist`；完整方法论见 `references/code-audit-and-cve-triage.md`）：

1. 列路由/控制器与中间件，标出未认证可达；找 flag 实际来源（环境变量、文件、DB、其他内网服务）。
2. 标用户可控源：query/body/header/cookie/path、上传内容、反序列化字段、上游响应。追踪过滤/规范化发生在哪一层。
3. 按语言看危险 sink（只是线索，需数据流可达）：

| 语言 | 高频 sink / 入口 |
|---|---|
| PHP | `include/require`、`eval/system/exec/shell_exec`、`unserialize`、`file_put_contents`、文件读、SSRF 封装器；ThinkPHP/Laravel 路由与反序列化链 |
| Java | `Runtime.exec`、SpEL/OGNL/EL、原生反序列化 `readObject`、JNDI/LDAP、模板引擎、上传后的类加载 |
| Python | `eval/exec`、pickle/yaml、SSTI、`subprocess/shell=True`、路径拼接、Flask session 反序列化 |
| Node | `child_process`、`eval/Function`、模板、`prototype` 合并到可执行 gadget、SSRF/文件读 |
| Go | 模板、`os/exec`、路径穿越、反序列化到接口类型；注意业务授权而非内存安全 |
4. 重点看“差一点”的校验：只检查前缀、只查字符串不查规范化后、只在客户端查、只校验一个字段、异常后回退到不安全分支。
5. 有 Docker/启动脚本时看环境变量、卷挂载、启动命令、服务间信任；Web 只负责到内网/文件/数据库时，继续追 flag 所在的后端或文件。不要只拿到 RCE 就停。

## 4. 复盘与收口

- 每个成功步骤保存可重放的请求（原始字节、cookie、时间条件）或源码行号；失败分支写“状态/响应差异 + 数字”。
- 用到真实网络交互时优先在 Windows 侧发请求或跑工具；WSL2（Kali-Linux）可做本地解析与 Linux 工具运行。限制并发与破坏性 payload；题目容器是唯一目标。
- 从 RCE/任意读继续到 flag 的最后一公里最容易卡：先枚举应用工作目录、启动参数/环境、配置、数据库与已挂载文件，再决定是否横向；拿到候选按 master 的原始字节规则提交。

## 5. 近期案例增补（2025–2026）

- **解析差异 SSRF**（强网杯 2026 `vaultlink`）：白名单只比对 URL 解析出的 hostname，不管端口、不解析后复核。`http://<白名单>%5C@127.0.0.1:31337/...` 校验侧看到白名单主机、连接侧把 `\` 并入 userinfo 连到回环；命中后看 `/config` 等内网服务，再打云元数据：阿里云 ECI 用 `100.100.100.200`，`/latest/user-data` 是 base64 → `gunzip` → Pod spec → env 里的 flag。先查云厂商再试地址，`169.254.169.254` 不一定通。
- **假 flag 辨别**：HTML 注释、`.git/config`、构建期固定文件、源码里的"仅本机可读"提示串常是诱饵；运行时注入/环境变量/平台回执才算。
- **PHP 组合链**（强网杯 2026 `ezphp`）：源码泄露 → SSRF 黑名单漏 `gopher://` → gopher 发原始 RESP 打 Redis → `PHPREDIS_SESSION:<sid>` → 伪造 `name|<serialized>` 触发 `session_start()` 反序列化 → 依赖 POP 链写文件（Guzzle FileCookieJar）→ WebShell。RESP 长度须按字节精确、gopher 只解一层编码；`session.use_strict_mode` 时先正常访问让 SID 落地；WebShell 避开引号用 `chr()`；落点要可写+可访问+交给 PHP 解析。
- **SSTI 无字母数字**（CISCN 2025 `Safe_Proxy`）：Twig `|attr`、`__globals__`、`select|string|urlencode` 索引拼字符、`|format` 拼数字。
- **综合靶场与组件链**：CISCN/长城杯 `.git` 泄露 → `.htaccess`+图片马 WebShell → 数据库翻凭证横移 → `pspy64` 监控 root 定时脚本提权；Next.js `CVE-2025-29927`（`x-middleware-subrequest` 绕过中间件）；Hop-by-Hop `Connection: Transfer-Encoding` / `Connection: close, X-User` 剥离鉴权头；只读容器内注册内存马。
- PHP LFI：`....//` 双写绕过 `../` 过滤；点号参数名被 normalize 成下划线（`cmd[66.99`）。
- 更多细节见 `references/recent-trends-2026.md` 第 2、10 节。

## 6. 组合链审计与防御复核要点（v2026.30.0）

- **会话密钥派生审计**：审查公开健康检查/诊断端点（如 `/api/health`）是否暴露 `machine_id`、盐值或 KDF 版本等可用于离线推导签名密钥的参数；核对签名覆盖的是编码前还是编码后文本，以及权限中间件实际校验的角色名（如 `administrator` 与 `admin` 差异）。
- **过滤器规范化与空白绕过审计**：审查 SQL 过滤逻辑是否仅拦字面空格与注释符而遗漏 `\t`/`\n` 等空白符（建议一律改参数化查询）；审查命令执行黑名单是否漏掉换行符 `\n`（建议禁用 `shell=True`）。
- **SSRF 地址归一化审计**：URL 校验必须在 DNS 解析后统一归一化 IPv4、IPv6 及 IPv4-mapped IPv6（如 `::ffff:127.0.0.1`）与替代数字表示，同时防止前端预览接口将用户可控密钥字段代转发为内部鉴权头。
- **模板引擎沙箱审计**：子串黑名单无法可靠阻断模板属性反射（如过滤器 `|attr(...)` 配合字符串拼接访问全局对象链）；应避免将不可信输入直接传入 `render_template_string` 等动态渲染入口。
