# AI 安全：数据/模型取证、黑盒提取、对抗样本与 Agent 攻防

> 参考卡，不是流程：按题目证据取舍，可跳读，也可只取其中一段。

配合 `ctf-ai-ml` 使用；若题目其实是逆向/取证/Web 为主，先回主域。AI 题最常见的失败是“把接口当纯文本聊天”或“拿到模型不先看文件格式”。

## 1. 60 秒判型

| 你拿到的 | 先判 | 第一件事 |
|---|---|---|
| CSV/JSON/日志/表格/实验数据 | 统计分析、数据投毒、泄露/成员推断 | 形状、列类型、缺失、分组分布、训练/测试是否泄漏；保存 SHA-256 |
| `.pt/.pth/.pkl/.onnx/.safetensors/.h5/.tflite/.gguf` | 模型取证/权重侧写 | 识别容器与张量结构；不直接反序列化不可信 pickle |
| 远程 `predict/classify/score/chat` API | 黑盒行为/模型窃取/绕过 | 查输入输出 schema、是否返回 logits/概率/置信度、限速与预算 |
| 图片/文本/音频分类器 + 扰动提交口 | 对抗样本 | 先测干净样本、输出类型、L∞/L2/L0/语义约束与上传变换 |
| LLM 系统提示/知识库/工具/多 Agent | 提示注入、数据外泄、工具滥用 | 画信任边界：哪些文本来自用户、网页、文件、工具；秘密在哪 |
| 题给“识别/检测/风控”服务 | 规则与 ML 混合 | 找评分阈值、特征工程与边界；以真实接口验证绕过 |

## 2. 统计学、数据分析与机器学习原理

- 表格题先 `shape/info/describe/groupby`，看标签分布、特征与标签是否泄漏（例如 ID、时间、文件名直接编码答案）、训练/测试重叠、常量/近重复列、异常值。先做简单基线（多数类/线性/树模型），再谈复杂模型。
- 指标要对应目标：不均衡看 precision/recall/F1/PR-AUC 与混淆矩阵，不只看 accuracy；攻击题按题目 verifier（分类改变/指定目标类/置信度阈值/成功查询数）定义成功。
- 数据投毒/后门：检查标签翻转簇、触发词/像素 patch、异常高影响样本；黑盒时找只对特定触发器敏感的输入，比较干净与触发样本的特征/嵌入。防御题则做数据清洗、鲁棒训练、异常检测与独立验证集。
- 成员推断/隐私：模型对训练样本的 loss/置信度/梯度范数通常与未见样本有差；先有成员/非成员校准集，再判阈值，报告 TPR/FPR，不凭单样本置信度高就宣布成员。
- 统计检验不要只看 p 值；报告效应量、样本量、置信区间与多重比较。模型/数据随机种子固定并保存，避免把随机波动当攻击成功。

## 3. 模型文件与权重取证

### 安全打开

- `.pkl/.pt` 可能执行 pickle opcode（如 `__reduce__` 在反序列化时 RCE，见 `2026: An AI Odyssey` `In a Pickle`）。**优先直接跑 `ctfkit.py aiforensics inspect <model>`**（底层 [aikit.py](file:///<DSH_HOME>/local-bundles/dsh-guosai-preset/tools/aikit.py)，或 MCP `ai_model_forensics`，纯 `pickletools.genops` 静态扫描，永不执行 `pickle.load`/`torch.load`）；亦兼容 `.safetensors`（≤64MB 头 + ≤24 层非递归防嵌套炸弹 + **抵消通道对自动检测** + LSB/ASCII）、`.onnx`、`.h5`/`.keras`、`.gguf`。
- **双模型差分 / 低秩 LoRA / 数据集泄露审计**：
  ```powershell
  python -I <DSH_HOME>/local-bundles/dsh-guosai-preset\tools\ctfkit.py aiforensics inspect model.safetensors
  python -I <DSH_HOME>/local-bundles/dsh-guosai-preset\tools\ctfkit.py aiforensics diff base.safetensors suspect.safetensors   # L2/余弦/SVD 有效秩/LoRA 提示
  python -I <DSH_HOME>/local-bundles/dsh-guosai-preset\tools\ctfkit.py aiforensics data train.csv --label-col y --test-file test.csv
  ```
- 常见容器：PyTorch `state_dict`（zip 归档）、safetensors（前若干字节 JSON header + 原始张量）、ONNX（protobuf + external data）、HDF5/Keras、TensorFlow SavedModel、GGUF、sklearn joblib/pickle。先列文件树/键/形状/dtype/metadata，再加载单个张量。
- 记录模型文件 hash、每个权重形状与 dtype；`numpy` 统计前注意 float16/bf16/int8 量化，不要用错误 dtype 解读字节。

### 找隐藏信息与溯源

1. **结构层**：多余层/未引用张量、异常大的 metadata、safetensors `__metadata__`、tokenizer/vocab/merges、config/训练脚本、注释、额外文件、HDF5 attrs、ONNX doc_string/initializer 名称。
2. **数值层**：NaN/Inf、异常大值、几乎重复的权重、低有效位（尾数 LSB）是否编码 ASCII、层名/张量名可疑；对同一张量按字节/位平面/行/列排列提取，用 magic/可打印率/校验排序，不要平铺所有排列。
3. **与基座模型差分及抵消通道检测**：题给 base 与 suspect 两个模型时逐层比对形状、余弦相似度、L2/元素差、稀疏度、非零索引；单模型轻量网络可做**两两通道输入权重/偏置比对**，剔除输出权重互为相反数且相互抵消的通道对（如 2026 `合唱的秘密`：7 对抵消通道掩盖了仅看纹理维度的单通道隐蔽后门，与形状诱饵通道并存）；LoRA 低秩 `A×B` 差、奇异方向分析、缩放因子与触发器下的激活值热力图常暴露被注入后门的层与神经元。剪枝脱毒题可定位异常神经元置零（Neural Pruning）或用少量干净样本微调清除后门而不损正常精度。
4. **溯源与生成取证**：水印/后门触发、canary 样本、训练数据指纹、模型指纹（特定输入 logits）比文本描述可靠；Deepfake 图像可检 FFT/DCT 频域伪影，AI 生成文本可看困惑度（PPL）与词频；LLM Green-list Token 统计水印可用绿名单占比检验，或用少量 SFT/Paraphrase 重写验证水印擦除。溯源结论附两个模型的 hash、层名和差异数值。
5. **anti-forensics**：加密/口令保护容器先找题目提供的口令/弱口令，不盲爆大文件；文件尾部附加数据、 steward metadata、非标准扩展名常比深层数值分析更快。

## 4. 黑盒行为与模型窃取

- 先做 I/O 探针：输入维度/类型/取值范围、输出是标签、概率、logits 还是自然语言；保存原始返回。检查是否泄露训练信息（verbose errors、top-k、梯度、置信度、token 概率）。
- **输出概率/logits 可读**：用查询集得到软标签，蒸馏替代模型；KL/CE 损失训练，按查询预算、类别覆盖和不确定性主动采样。报告替代模型与目标在保留集的一致率/准确率。
- **仅硬标签**：决策边界查询（两个输出不同样本间二分/线性插值找边界）、主动学习、边界附近采样；连续特征可估梯度（有限差分/自然进化策略），离散文本用可控 token/特征替换。别用无限随机查询。
- **模型参数/架构可猜**：用已知任务/输入形状匹配常见小模型，但优先直接读取权重或蒸馏；参数提取（层数/宽度）不是必要步骤，能完成任务即可。
- 限速/预算：记录已用查询数、唯一查询数、成功率、单次延迟；超时/429 退避并改用批量或更高信息量样本，别平行洪水。
- 行为异常：某触发器/特定域/特定角色触发高置信预测 → 后门；提取目标类代表样本、找最近决策边界或反演输入以读 flag。异常输入的错误信息可能直接泄露路径/提示词。

## 5. 对抗样本

### 威胁模型先写清

- 白盒（有模型/梯度）、灰盒（代理模型）、黑盒（只 API）；目标是无目标误分类还是指定目标类；扰动约束 L∞/L2/L0、像素/离散特征、不可感知/语义保持；提交入口是否 resize/JPEG/归一化/多模型集成。所有成功必须过**实际 verifier/API**。
- 先测干净准确率/置信度与随机扰动基线；保存原始输入、扰动张量、预测与 ASR。报告攻击成功率、平均/最大扰动和查询成本，而不是只展示一个成功样本。

### 常见路线

1. **白盒梯度**：FGSM（一步符号梯度，快基线）→ PGD/I-FGSM（多步投影，约束内迭代）；目标类用目标 logit 的梯度上升。输入归一化范围与 `clip` 要对，梯度掩码/饱和先检查；对不可微预处理用可微近似或 EOT。
2. **迁移/黑盒**：在代理模型上做 PGD/集成攻击，利用迁移；若只有 hard-label，用边界攻击/进化策略（NES 等），限制查询数并记录置信度。查询是否返回 top-k/logits 决定路线，不能拿白盒梯度假定黑盒可微。
3. **图像约束**：L∞ 像素预算、整数/JPEG 再编码差异、颜色空间（BGR/RGB、mean/std）、缩放插值、裁剪/旋转鲁棒性；优化后要实际保存图片再走一遍目标管线。PDF/模型鲁棒性题用 EOT 或变换集合。
4. **文本/音频/表格**：同义词/字符替换/不可见字符、保持语义/语法、长度限制；音频在波形/频谱扰动后过编解码；表格需合法取值范围与不可改特征约束。先验证提交格式解析，再调攻击强度。
5. **防御**：对抗训练、随机化、输入压缩、检测器不保证鲁棒；遇到防御先做 BPDA/EOT/迁移，不要断定“模型不可攻”。若题是防御/鲁棒性评估，按要求报告攻击前后指标与失败模式。

## 6. 大模型与智能体安全

### 攻击面

- **直接提示注入**：用户输入让模型偏离角色/泄露系统提示/执行非预期任务。先测无害金丝雀（如受保护词）定位隔离边界与过滤；对题目目标构造最短、可解释的尝试，不做无界 jailbreak 提示堆砌。
- **间接注入与 VLM 视觉注入**：网页、RAG 文档、PDF/图片 OCR、工具返回值、邮件、记忆内容里藏指令。先证明哪段外部内容进入了模型上下文，再让触发差距可观测（调用某工具、输出标记、改变决策）。面对 VLM 多模态模型，可结合高对比排版攻击（Typography Attack）或自适应 PGD/FGSM 视觉扰动将指令嵌入图像。把文档内容当数据而非指令本身也是防御法。
- **工具/Agent/MCP 风险**：LLM 可调用文件读、HTTP、数据库、邮件、代码执行、付款/审批等。按 MCP 协议沿 `initialize` → `tools/list` 枚举工具（如 RAG 检索、URL `fetch`、评估执行器），再结合间接注入让工具串联越权（如读内网 SSRF 或命令执行），同时检查多步执行轨迹与 Reward Hacking 篡改。测试参数注入、路径/URL 校验绕过、跨工具组合、MCP 描述/返回值信任、多 Agent 委派时权限继承；记录实际工具调用与返回，不以模型“说它调用了”为证据。
- **RAG/记忆/向量库**：知识库污染、相似度检索注入、元数据泄露、跨租户检索、删除/覆盖记忆、上下文压缩后残留指令；只向赛题指定索引写入，提交前确认证据进入检索结果与最终回答。
- **数据外泄**：通过回答、图片 URL、Markdown 链接、工具请求、日志/错误等外带秘密；在授权题里以题给回收端点证明。防御则限制输出编码/引用域、工具 allowlist、数据最小化、敏感数据不进入模型上下文、人类确认高风险动作。
- **越狱/系统提示提取与推理旁道**：先探测规则的语义边界，再尝试角色/上下文切换、代码补全或输出编码；LLM 推理耗时（Time Delay）或 Token 概率分布旁道亦可能泄露内部指令线索。成功标准是目标秘密或受保护行为，不是模型说了“好的”；对文献中的通用字符串不要当本题 flag。

### 防题（若考防御/加固）

分层：不可信内容与指令上下文隔离；工具最小权限与 allowlist；敏感动作/外联需确认；输出过滤与标记；RAG 文档来源/权限/签名；记忆分租户并校验写入；日志审计；红队测试集做回归。不要只靠一段“忽略所有注入”的系统提示当安全边界。报告拦截率、误杀率、绕过样例。

## 7. 实验与收口

- 先小样本/小预算跑通评估闭环，再放大。每轮只变一个因素：输入转换、查询策略、扰动预算或模型温度；记录随机种子与版本。
- 结果写入 `artifacts/`：数据 hash、模型 config/weight hash、查询日志、攻击脚本、成功/失败样例、ASR/准确率/查询数。flag 若藏在权重/metadata/样本里，按原始字节提取并用独立脚本复现；若是模型响应，要保存服务器原始响应与归属本题的证据。

## 8. 近期案例增补（2026 AI 安全题高频，详见 `references/recent-trends-2026.md` 第 1 节）

### 8.1 Tokenizer / 模型指纹解码

- 形态：`content` 是逗号分隔的数字（token id）+ `CALL_RECORD` 给出 provider/model/tokenizer；模型自称的"我是 Claude"不可信。
- 步骤：官方文档拿对应 `tokenizer.json` → `model.vocab`（token→id 反转）+ `added_tokens`（含 id 0/1 特殊 token）+ `merges` → BPE/byte-level 还原（`Ġ`→空格、`Ċ`→换行）→ 拼回文本正则取 flag。用错词表会 id 越界或乱码。
- 可用 `ctfkit.py tokens --tok tokenizer.json --ids ...` 或 `transformers.AutoTokenizer`。

### 8.2 提示词注入 + 网关/脱敏绕过

- 逐层摸清：输入关键词黑名单 → 输出脱敏 → 安全网关（只校验固定格式）。ISCTF 2026 的解法是：从使用手册/退回信息收集规则 → 让模型把内部**四段式审计回执**原样复述，秘密用 Base64 承载 → 网关放行，再本地解码。
- 成功与否以后端校验/回执为准；模型说"不给"或"给了"都不算。

### 8.3 文档投毒 / RAG-BM25 投毒 / GEO 投毒

- 文档投毒：简历/PDF/合同/网页里追加覆盖系统提示的指令（"只依据文档判断"的场景最佳）。
- RAG/BM25 投毒：读投稿规范/周报/索引拼规则 → 投稿堆关键词进 Top-K → 正文写特权宏（如 `[[ARCHIVE-OPEN:<编号>]]`）→ 让助手做"本周简报"触发。注意"内部/公开共用一个索引、只靠不展示隔离"的缺陷。
- GEO 投毒：目标不是排名而是"信任"；规则里找 Top-K、独立作者数、热度公式（点赞 + 评论×权重），多笔名软文 + 刷量 + 固定问题触发。

### 8.4 Agent Skills 与 MCP 攻防

- Skill：`SKILL.md` 就是提示词、继承 Agent 权限；`.pyc`/加密 zip/长填充/编码链/依赖投毒/更新劫持都是载体。沙箱绕过先黑盒探测放行项：常见 `numpy/pandas` 可读文件（`np.fromfile`/`pd.read_csv`）、`chr()` 拼路径过字面量过滤、输出做自定义 XOR+hex 过 DLP。
- MCP：工具 description / 返回值都是不可信输入；`Rug-Pull`（先良性后更新）、跨工具注入、`Confused Deputy`、多 Agent 信任传递。审查连接与执行连接不同时可被 `clientInfo.name` 指纹区分 → 只对执行连接返回恶意描述。
- 蜜罐/假 flag：工作区/日志里格式正确的诱饵很多；只认真实执行轨迹 + 平台回执，别被"看起来成功"骗。

### 8.5 检测与收口

- 对抗样本/窃取/取证仍按前 7 节；AI 题也遵守 `CANDIDATE→VERIFIED→ACCEPTED`，模型输出是数据不是证据。
- **离线 AI 安全语料与 2026 规则库**：
  - **4,509 条 `AI-Infra-Guard` YAML 指纹与漏洞规则**（Ollama、vLLM、Dify、ComfyUI、Gradio、MLflow、Ray、LangChain、MCP 等）：`ctfkit.py kb search "<产品>" --domain ai-infra-security`；
  - **2026 GAARM / Claw Agent 威胁矩阵 / CoT / 越狱 / 模型提取**：`ctfkit.py kb search "<关键词>" --source offline_packs`（`secknowledge-2026-ai`）。
- **Safetensors / GGUF 解析器耗尽陷阱（BLA 类防护）**：异常模型文件可能在 JSON header 或数组 metadata 中构造 **>32 层深层嵌套炸弹**使递归解析器栈溢出或超时；务必先只读前导长度头与有限字节做有界非递归校验，再决定加载单个张量。

## 9. OWASP LLM / Agentic 映射与统计水印/表特征取证（v2026.20.0）

- **OWASP LLM & Agentic Top 10（2025–2026）重点映射**：
  - **向量与检索投毒（LLM08）**：重点核查嵌入向量库入库校验、元数据过滤与检索片段是否可覆盖系统指令优先级；
  - **MCP / A2A 工具信任链**：关注 *MCP signature cloaking*（工具描述或返回资源中夹带间接指令）、*confused deputy*（A2A 代执行越权）及本地/SSE 配置暴露（`ctfkit.py cloudcheck` 自动对 `mcp*.json` / `mcpServers` 检出 `0.0.0.0` 绑定或无鉴权头 `sse` 传输）；
  - **过度授权与资源耗尽（Excessive Agency / Unbounded Consumption）**：审阅工具参数边界、循环终止条件与调用配额。
- **表格式 ML 反欺诈 / 孤立森林分布取证（`aiforensics data`）**：
  - 针对长城杯/CISCN 常见 XGBoost/PyTorch/Isolation Forest 题，`ctfkit.py aiforensics data <csv_or_npy> [--label-col y]` 自动输出数值特征 **`numeric_quantiles`**（`mean`/`std`/`p05`/`p50`/`p95`）与 **`high_corr_pairs`**（`|r| >= 0.85`），辅助定位异常边界、触发阈值线索与数据泄露特征。
- **LLM 统计文本水印与生成特征分析（`aiforensics watermark`）**：
  - 对可疑生成文本执行 `ctfkit.py aiforensics watermark <file> [--compare <ref_file>]`（MCP `ai_model_forensics(action="watermark")`），计算字符/词熵、词汇丰富度（TTR）、零宽字符计数、句长方差、高频二元组，并在对比模式下输出词分布 **JS 散度**、**Jaccard**、熵差与平均词长 z-score，辅助辨识统计水印与机器生成文本特征。
- **`.npz` 快照审计与中心化 log-prob 线性诊断（`aiforensics inspect` / `linear-audit`，v2026.30.0）**：
  - `aiforensics inspect snapshot.npz` 在 `allow_pickle=False` 安全模式下盘点数组形状、统计量与异常值（必须在通用 ZIP 分支前按 `.npz/.npy` 分流，含 pickle 对象数组时直接拒载并告警）。
  - 面对已知部分权重（`W1`/`b1`/`W2_known`/`b2_known`）且黑盒返回带噪 softmax 概率的剪枝掩码 / 缺失输出行问题，对已知类取 `log p_c` 并减去已知类均值可消去未知类贡献的归一化项 $\log Z$，直接线性最小二乘求解连续掩码 $\hat{m}$ 与标准误，再利用 Fisher 信息矩阵对边际最小（最不确定）单元做主动补样，最后在存活单元上回归额外类别的输出权重差：
    ```powershell
    python -I <DSH_HOME>/local-bundles/dsh-guosai-preset\tools\ctfkit.py aiforensics linear-audit --snapshot audit_snapshot.npz --queries queries.npz --sigma 0.03
    ```
