# 密码学及杂项：判型、国密、格/后量子与侧信道

> 参考卡，不是流程：按题目证据取舍，可跳读，也可只取其中一段。

配合 `ctf-crypto`、`ctf-misc`、`ctf-forensics` 使用。本页只补“先判哪一族、容易看错什么”；ECC 判别细节见本节与 `ctf-crypto`。

## 1. 第一张判别表

| 手上是什么 | 先判 | 第一个廉价动作 |
|---|---|---|
| 编码文本、乱码、压缩包、图片/音频/文档 | 编码链/容器/隐写 | `ctfkit.py triage <f> --deep`，按分数从高到低；只判型时看 magic 与嵌套层 |
| `n,e,c`、多组模数/签名 | RSA 族 | 分解小因子、平方差、公因数、私钥小、指数小/共模 |
| 曲线参数 `p,a,b,G,n` 或点/签名样本 | ECC/签名 | 先用 Python 判奇异/异常/光滑阶/低阶；看 nonce 是否复用或有偏 |
| 模数 + 多项式/矩阵/小未知量 | 格/LWE/Coppersmith | 先写方程与上界，估维数和根界；能代数消元就不建格 |
| 公钥/KEM/签名文件 | PQC 或实现缺陷 | 认算法与版本；找重复随机数、相同种子、解封装 oracle、泄露 |
| 密文 + 加解密/报错 oracle | 分组/流模式或 padding oracle | 先测长度变化、错误预言机、nonce/IV 是否复用 |
| 大量随机输出/时间戳 | PRNG | 判 MT/LCG/xorshift/Java/Python/系统 RNG；找状态泄露 |
| `.trs/.npy/.csv` 波形、功耗、时间序列 | 侧信道 | 几条轨迹？已知明文？对齐？泄露点是 S-box、乘方还是分支？ |
| 纯逻辑/规则/信号/编码谜题 | Misc | 用 `ctf-misc` 的信号、约束、编码、音频分支；别误投成密码攻击 |

凡是“算出来不对”，先查**编码层**（bytes 还是 hex 的 ASCII）、**字节序**、**参数顺序**、**版本的填充/域分离**、**输出截断**，不要立即扩大搜索。

## 2. 编码、古典与载体

- 编码：先识别字符集与长度特征；逐层尝试 hex/base32/base64/base64url/base58/base62/base85/a85/URL/HTML/UTF-7/UTF-16/GBK、Caesar/ROT/XOR、拼图换位、零宽。`ctfkit.py codec <text>` 可批量试解码（已支持空格分隔二进制/十进制与无错填充 Base85）；保留每层中间结果，别只留最终猜测。
- 压缩/嵌套：看文件尾是否附 ZIP、`flag` 头、PK 改写、伪加密位、注释、Unicode 路径、加密 ZIP 的已知明文攻击条件。解压前限制路径，避免 Zip Slip 写到工作目录外。
- 图片：先 `ctfkit.py triage`，再 `ctfkit.py stego --deep`（已覆盖 RGB/RGBA/Alpha 与交错 LSB 及 PNG 文本元数据）。最高回报依次常为：IEND/EOI 尾附、文本块/EXIF、嵌入压缩包、调色板/位平面、JPEG DCT。位平面全枚举只在明确线索或高分候选失败后做；记录枚举的通道×位×位序×偏移共多少组合。
- 音频：先看 spectrogram、左右声道差、LSB、倒放、摩尔斯/DTMF/SSTV；先做全段图再局部放大。
- 流量/内存/磁盘/文档：按 `ctf-forensics`；原始镜像只读，先记录 SHA-256，用副本与工具输出目录；先 `capinfos/tshark` 看协议层级，再导出对象；内存镜像直接在 WSL 用 `vol -f mem.raw linux.pslist/bash/netscan/lsmod`（Volatility 3 2.28.2 已装），不要一上来 strings 几个 GB。
- 容器与文档：元数据、隐藏页/批注、嵌入对象、宏、修订记录、页序、外部链接；PDF 可同时查对象流与增量更新。
- 多字段题：逐字段独立验证来源，再用 `ctfkit.py flag` 记录；不要把猜出的分隔符与猜出的字段值同时穷举，先证字段。

## 3. 公钥密码

### 3.1 RSA

按成本从低到高，不要直接 `factorint` 大整数：

1. 小因子试除、`gcd(n_i,n_j)` 共因子、`n` 为完全平方；`e` 很小且明文短/可广播 → 直接开根或 Håstad。
2. `p,q` 很近 → Fermat；`e=3` 且线性相关明文 → Franklin–Reiter；已知 `p` 或 `q` 的高位/低位 → Coppersmith 小根/部分因子（直接调用 `lattice_math.py known-factor`，详见下文）。
3. 私钥指数小 → Wiener；更一般小 `d` → Boneh–Durfee（先估界与格维数）。
4. 同密文多模数（共模）→ 扩展欧几里得合并；注意 `e_i` 是否互素、`m` 是否大于某个 `n_i`。
5. 解密/报错 oracle：Bleichenbacher 类、café/ROBOT、线性 padding/奇偶 oracle；先量 oracle 区分率和每次能缩小多少比特，再决定是否值得恢复。
6. 签名：低指数无完整编码校验可伪造；CRT 故障签名满足 `s^e ≠ m (mod n)`，`gcd(s^e-m,n)` 直接分解；PKCS#1 v1.5 验签过宽、PKCS#1 v1.5 签名广播可尝试 Bleichenbacher 伪造（条件严格，先读验证器）。
7. 参数或题面生成脚本有缺陷（素数复用、弱 RNG、相邻素数、共享 `p`）优先于通用分解。

#### 无 SageMath 已知部分素因子 Coppersmith（`lattice_math.py known-factor`）
- **适用判据**：先算界 `beta = factor_bits / n.bit_length()`，需满足 `unknown_bits < beta^2 * n.bit_length()`（例如 512-bit RSA、256-bit 素数时上界约 128 bit）。
- **最高频坑**：`unknown_bits` 必须用 `factor_bits - prefix.bit_length()` 计算，**不要用字节长度 `len(hint)*8`**——前导 0 比特导致的 1 位偏差就足以让整张格失效。
- **一键求解与全模数回验**（同时支持 `--prefix` 已知高位和 `--suffix --known-low-bits` 已知低位；单因子解密 `pow(c, d_q, q)` 后自动校验 `pow(m, e, n) == c`）：
  ```powershell
  python -I <DSH_HOME>/local-bundles/dsh-guosai-preset\tools\lattice_math.py known-factor --n <N> --unknown-bits <k> --prefix <hi> --e <e> --c <c>
  python -I <DSH_HOME>/local-bundles/dsh-guosai-preset\tools\lattice_math.py known-factor --n <N> --unknown-bits <k> --suffix <lo> --known-low-bits <m_bits> --e <e> --c <c>
  ```

### 3.2 ECC、DH 与签名

- 先判曲线与群阶：奇异性、`#E=p`（Smart）、光滑阶（Pohlig–Hellman + BSGS/CRT）、低嵌入度（MOV）、小子群。用 Python/sympy 判型；本机没有 SageMath。通用大素数阶不盲目跑 BSGS。
- 交互 oracle 且不校验点：试无效曲线攻击，投递同 `a` 异 `b` 的小阶点，收集 `d mod l_i` 后 CRT；只收固定点的方案不适用。
- 签名先看随机数：ECDSA/DSA 重复 `k` 直接恢复；部分 nonce 位泄露/偏差、不同曲线/哈希或无 `r` 范围检查 → 格/HNP。验签方接受的字段顺序、哈希与编码也要逐一枚举，但每次只改一个。
- 共享 DH：小子群/参数不合法、静态重复私钥、弱离散对数；调包/未认证参数题先画双方消息状态机。
- 签名认证协议的漏洞常在实现：不验公钥归属、跳过验签、比较非恒定时间、把解密当签名、域名/上下文未绑定。先验证“我能让合法验证器接受哪条新消息”，再谈伪造数学。

## 4. 对称加密、序列密码与签名/哈希

- ECB：同块同密文、块重排/删除/替换、字节翻转；先做块边界与模式识别。
- CBC：IV 可预测/未认证；bit flipping；padding oracle 用错误类型与延迟区分，逐字节约 `256×块长` 次查询，先确认 oracle 真的区分；记录查询数。
- CTR/OFB/CFB：nonce/IV 复用导致 keystream 复用，`C1⊕C2=P1⊕P2`；GCM/CCM 重用 nonce 可恢复认证子密钥与 GHASH 伪造，先确认两种情况用的是同一 nonce。
- 流密码：两段密文异或看自然语言/结构化明文；RC4 找已知偏置或密钥复用；LFSR 用 Berlekamp–Massey 从 2L 位恢复；状态机题把输出写成已知状态的线性/非线性方程。
- 哈希/MAC：普通 `H(secret||m)` 可长度扩展（SHA-256/MD5/SM3 类 Merkle–Damgård）；`H(m||secret)` 不行。HMAC、加盐慢哈希、AEAD 不套此攻击。CRC/奇偶校验是线性映射，已知部分明文可解漏位；CRC 不是密码学 MAC。
- 实现缺陷：弱随机源、时间种子、计数器偏移、密钥截断、常量时间违背、异常泄露，通常比攻击原算法更快。先看题目给了哪些生成/验证代码。

## 5. 国密算法：别只认名字，要落到实现

| 算法 | CTF 常见入口 | 高频陷阱 / 攻击面 |
|---|---|---|
| **SM3** | 摘要、HMAC、口令/证书、SM2 的 ZA | 512-bit 分组、Merkle–Damgård：秘密前缀 MAC 可长度扩展；已知碰撞/碰撞差分题通常有现成条件，不要盲算。核对输出是注册的 256-bit 值还是 hex 文本。 |
| **SM4** | 128-bit 分组与密钥，ECB/CBC/CTR/GCM 等模式由题封 | 算法本身不因“国密”而可爆破；看模式、IV/nonce 复用、padding oracle、密钥派生、魔改 S-box/轮密钥扩展（结合校验和回推）以及实现层 S-box CPA/DFA 侧信道。 |
| **SM2** | 签名/验签、公钥加密、密钥交换 | `ZA=SM3(ENTL∥ID∥a∥b∥xG∥yG∥xA∥yA)`，`ENTL` 是 ID 的**比特长度**两字节；默认 ID 常为 `1234567812345678`，但题目可改。签名 `e=SM3(ZA∥M)`，`r=(e+x1) mod n`，`s=((1+d)^-1(k-rd)) mod n`。nonce 复用/偏差可恢复私钥，公式与 ECDSA 不同。加密常见 `C1∥C3∥C2` 或 `C1∥C2∥C3`，取决于标准/实现；注意 `C1` 未压缩点、是否带 `04`、DER/裸拼接、KDF 长度与 `x2∥y2` 顺序。本机 venv 已装 `gmssl`，可直接解密/验签对拍。 |
| **ZUC** | 128-bit key/IV 的流密码，常见逐字 keystream | 复用 key/IV → 直接异或 keystream；若题目给出低位/线性截断 `leak` 与汉明重量（popcount）约束，可先从低位筛 32-bit 字候选，再用重量与 CRC32 校验锁定输出流，无需硬破全状态。 |
| **SM9 / 国密协议** | 标识密码、证书、TLCP/TLS 国密套件 | 先识别具体协议与库（如 GmSSL、BouncyCastle），确认曲线、ID、编码和引用标准；CTF 多数是拼接/验签/随机数实现漏洞，而非从零破配对。 |

可用 Windows venv 的 `gmssl` 或 Python/WSL 库先验证向量，再与题目输出对拍；不要让两套库的默认 ID、ASN.1 编码或 hash 模式差异伪装成“算错”。

## 6. 格与后量子

### 格

1. 先把题写成方程：未知数、模数、系数、上界、误差分布。能约简成线性方程/小维数格先做；不先随手调大 LLL 参数。
2. 常见模板：小根 Coppersmith、线性同余 + 小噪声的 LWE/embedding（无模数或小参数先试 `numpy.linalg.lstsq`）、NTRU 密钥关系、ECDSA/DSA 的 HNP、背包/子集和。对每一模板确认界：`|x|<X`、误差界 `B`、样本数 `m`、维数 `d`；先小规模已知答案自测恢复逻辑。
3. 本机**无 SageMath**：格归约与代数求解优先调用 `tools/lattice_math.py`（`gmpy2` 加速，共 **20 子命令**：`lll|cvp|wiener|common-mod|hastad|fermat|crt|bsgs|knapsack|coppersmith|known-factor|lcg-crack|gf-solve|berlekamp-welch|ortho-hss|ecc-solve|hnp-solve|bm-lfsr|franklin-reiter|cpa-aes`）或 WSL **`fpylll 0.6.4`**（已装），也可结合 Z3 约束求解；维数/系数过大时先分解降维。结果不对查基底顺序、缩放权重、目标向量位置、取整与中心化。
   - `lcg-crack --states '[s0,s1,s2,s3,...]' [--m M] [--predict 5]`：已知明文异或还原出 ≥4 个连续状态时，自动 GCD 恢复未知模数 `m` 与 `(a,c)` 并推算前后状态；
   - `gf-solve --matrix '[[...]]' --rhs '[...]' --p <prime>`：`GF(p)` 精确 Gauss-Jordan 消元（返回特解与零空间基，覆盖 `GF(2)`/`GF(3)` 类题如 `Titanium Lock`）；
   - `berlekamp-welch --points '[[x0,y0],...]' --k <coeff_count> --p <prime>`：带噪多项式插值与错点定位（`deg(f) < k`，如 `错音的秘密`）；
   - `ortho-hss --samples '[h0,...]' --n-vars <n> [--modulus M] [--scale-bits B]`：Nguyen-Stern 正交格隐藏子集和攻击（自动抽取 `{0,1}` 二进制私钥行）；
   - `ecc-solve`：支持国密 **SM2 / ECDSA 随机数复用**（`--sig1 r1,s1,z1 --sig2 r2,s2,z2 --n N [--sm2]`）、**异常曲线 `#E=p` Smart 攻击**（Renes-Costello-Batina 齐次射影环提升，无 SageMath）与光滑阶 **Pohlig-Hellman + BSGS**（`--order`）；
   - `hnp-solve --n <N> --leak-bits <k> --sigs '[[r,s,z],...]'`：Kannan 嵌入 Hidden Number Problem 恢复偏置 nonce ECDSA 私钥；
   - `bm-lfsr --seq '<01串或JSON>' [--p 2] [--predict 16]`：精确 `GF(p)` Berlekamp-Massey 恢复 LFSR 抽头与后续序列；
   - `franklin-reiter --n <N> --e <e> --c1 <c1> --c2 <c2> [--a 1] --b <b>`：相关明文 RSA `Z_N[x]` 首一多项式 GCD；
   - `cpa-aes --traces <file.npz|.npy> [--plaintexts <pts.npy>]`：NumPy 向量化首轮 AES-128 S-box 汉明重量相关功耗分析。

### 后量子

- 先认规范与版本：Kyber/ML-KEM（FIPS 203）、Dilithium/ML-DSA（FIPS 204）、SPHINCS+/SLH-DSA（FIPS 205）、Falcon、NTRU 等参数集。旧 Kyber v2/v3 的编码、哈希与参数名可能不同。
- 常见 CTF 不是破格，而是：重复/低熵种子、PEM 私钥截断泄露 64B 种子（可直接再生私钥解封装，如 TsukuCTF `PQC1`）、共享矩阵或密钥、复用随机性、封装 oracle、非恒定时间隐式拒绝侧信道（`KyberSlash`）、ML-DSA 随机掩码 `y` 偏差 HNP。先找重复与线性关系。
- ML-KEM/Kyber 密钥/密文复用题做**代数判定**：利用 `t_i-t_j=(A_i-A_j)s+e_i-e_j` 的小系数结构，或 NTT 域逐槽线性关系，不要只比字符串/字节。

## 7. 实现缺陷与侧信道

### 先做实验设计

- 列出轨迹形状、样本数、输入是否已知/可选、是否有密钥固定或重随机；记录基准相关性/分类准确率。没有量到泄露，不写长脚本硬跑。
- 先对齐再分析：按明显峰值/触发点切片，检查漂移；能固定随机性就固定。降噪用多轨迹平均只是手段，不能替代正确泄露模型。

### 常见路线

| 场景 | 判别 | 路线 |
|---|---|---|
| 对称加密功耗/缓存 | 已知明文，能按字节分片 | CPA/DPA：假设密钥字节 → 中间值（首/末轮 S-box）→ HW/HD/bit 模型 → 用 NumPy 向量化算 Pearson 相关系数/SNR；每字节最高峰作候选，全 key 用可重放验证。先估算正确密钥对应的相关性是否显著高于噪声。 |
| 对称故障 | 同一明文在故障与正常下各有多条密文 | DFA：比较密文差分，按最后一两轮假设故障位置/字节，过滤使差分扩散符合模型的候选（如 AES 的 Piret–Quisquater 思路）。 |
| RSA-CRT 故障 | 两条不同故障签名、同一 `m,n,e` | `gcd(s^e-m mod n,n)`；重复取最大公因子并确认 `1<g<n`。 |
| 时序/报错/资源 | 可重复的延迟/错误差异 | 先证明差异随秘密位/字节单调且信噪比足够，再采集；比较基线、分位数而不是单次时间。 |
| 掩码/隐藏 | 一阶相关性平 | 高阶/多变量、模板、对齐或找实现 bug；不要因未命中一阶 CPA 就断言不可做。 |

攻击成功条件最终都要回到**独立验证**（恢复密钥能解密/签名、候选唯一性、正确率），并报告轨迹数、噪声基线、泄露模型与计算量。

## 8. 杂项与取证的止损点

- 先按 `ctfkit.py triage` 的分数取最高候选；每个候选只做能造成明显状态差异的验证。低分项只用于判型，不在其间轮流耗时。
- 同一隐写族连试两个不同工具/参数都无结构信号，就换载体层（尾部数据→元数据→位平面→音频），不要继续调阈值。
- 进口令爆破/大规模字典前先算候选空间和可验证 oracle；无 oracle 的“看起来像”不算命中。
- 取证结论写清原始证据路径、偏移/页/包号与提取命令；最终 flag 与原始载体字节对应。
- **MISC 9 域全链路专武（图片/压缩包/流量/WebShell/音频/零宽/SNOW/PDF/Docker whiteout）**：直接转 **`references/misc-mastery.md`**，调用 `ctfkit.py png|zipkit|imgdeep|audio|pcap|textsteg|forensics`（或按需 `mcp__vanguard_ctf__*` 工具）。

## 9. 近期案例增补（2025–2026）

- 自定义 SIMD/ARX 分组密码（强网杯 2026 `vmshare`）：16 条 `uint16` lane 互相独立 + 每轮可逆 + 密钥被 `& 0xffffff` 截到 24 bit → 取前 3 条 lane 当 48-bit 指纹做 meet-in-the-middle（2^24 正向表 + 2^24 反向查表）。先证明 lane 解耦与可逆性，再谈降维。
- 同一密文可能对应多个等价 flag（被截断的高位、大小写）→ 枚举等价类，用平台回执定官方写法，不靠猜。
- RSA 带 hint：两个 hint 的线性组合取 `gcd(hint1·i − hint2·j, n)` 小范围爆破；`a·n` 与 hint 的二次关系可直接配方求根（CISCN 2025 `rasnd`）。
- 自定义 Base64 字母表 / 链式 XOR 自解密：表在只读数据段，解密方向从高地址往低地址；用已知明文 `flag{` 回代验证。
- 国密与后量子实战案例：V1t CTF `China Crack?`（SM2 弱私钥用 `gmssl` 解密、ZUC 低位截断与汉明重量剪枝）、TsukuCTF `PQC1`（ML-KEM-768 PEM 64B 种子截断）、CISCN `LWEWL`/`babypqc`（LWE 最小二乘与 LLL/Babai CVP）、ISW 应急内存取证（WSL `vol` 查异常服务/定时任务/外联心跳）。
- **常见库与性能提示**：`Camellia` 在 `cryptography.hazmat.primitives.ciphers.algorithms.Camellia`（不在 `pycryptodome` `Crypto.Cipher`）；双 LCG 优先用 `lattice_math.py lcg-crack`，大批量 MurmurHash3 / Bloom / GF(2) CRC / SPN 爆破优先编译 MinGW `gcc -O3` 小程序或放后台 job。
- **2025–2026 PQC、PRNG 与新增求解器速查（`lattice_math.py`，25 子命令，v2026.23.0）**：
  - **ML-KEM (FIPS 203 / Kyber) 与 ML-DSA (FIPS 204 / Dilithium)**：优先逐字节核对标准序列化、压缩位宽、中心化区间与 NTT 系数规约；留心解封装失败 oracle、错误中心化、噪声向量过小/稀疏或种子截断问题；
  - **小噪声 LWE / Truncated LWE**：直接调用 `lattice_math.py lwe-solve --A '<2D JSON>' --b '<1D JSON>' --q <q>`（Primal Kannan 嵌入 LLL，自动回代验证 `(A*s + e) % q == b % q`）；更高维再切 WSL `fpylll` BKZ；
  - **Python `random` / MT19937**：已知 ≥624 个连续 32 位输出或单个输出需逆向 tempering 时，直接调用 `lattice_math.py mt19937 --outputs-file outs.json --predict 5` 或 `--untemper <val>`；
  - **光滑 $p-1$ RSA 模数**：调用 `lattice_math.py pollard-p1 --n <N> --B1 100000 [--B2 500000]`（含 Stage-1/2 分批 GCD 优化）；
  - **中小素因子合数分解**：调用 `lattice_math.py pollard-rho --n <N>`（试除 + Miller-Rabin + 递归 Brent Pollard-Rho，自动验证全部素因子乘积等于 `N`）；
  - **RSA `dp` / `d` 泄露恢复因子与解密**：调用 `lattice_math.py rsa-dp-leak --n <N> --e <E> (--dp <DP> | --d <D>) [--c <C>]`（自动校验 `p*q==n` 并输出恢复的 `d` 与明文）；
  - **SM2 / SM4 实现缺陷检查单**：SM2 先查随机数 `k` 复用/偏置（`ecc-solve --sm2`、`hnp-solve`）与素域/曲线参数；SM4 聚焦轮函数 S-box 差分故障分析（DFA）与侧信道迹对齐（类似 `cpa-aes` 相关性思路）；
  - **嵌套 RSA 与周期性**：留意 `inner_mod`/`outer_mod` 公因子与 Pisano 周期（如模 16 序列）。
  - **新增 3 个数学/同态辅助子命令（`lattice_math.py`，共 28 子命令，v2026.30.0）**：
    - `small-order --p <prime> [--order <k>]`：求素域 $\mathbb{Z}_p^*$ 中阶整除 $p-1$ 且满足 $g^2 \not\equiv 1$ 的小阶元 $g$ 与幂次表（如 `p % 4 == 1` 取 4 阶元）；
    - `rsa-pad-root --n <N> --e <E> --c <C> [--tail-bytes <k> | --scale <S>]`：模 $n$ 消去尾部零填充因子 $256^{e \cdot k}$（或显式乘法缩放因子）后开精确整数 $e$ 次方并校验回代；
    - `ckks-inspect --context <file> [--ciphertext <file>] [--matrix A.json --offset r.json]`：解析 TenSEAL 序列化 CKKS 上下文（兼容原始二进制与 Python `b'...'` repr），检查是否包含私钥、解密密文并可选解近似线性方程 $A^T m \approx y - r$。
  - **CTR 密钥流复用核查**：多段同密钥/同初始计数器密文若已知其一明文，直接异或恢复前缀密钥流核验其他段提示（如尾填充长度参数 `l`）。
- 更多细节见 `references/recent-trends-2026.md` 第 4、9、10 节。
