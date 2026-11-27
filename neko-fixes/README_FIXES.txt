NekoSportsWorldTool v0.3.0 安全性和可靠性补丁
更新日期：2026-11-27

使用方法
1. 在 Windows 上将整个 ZIP 解压到一个新文件夹（不要在压缩包里直接运行）。
2. 双击 Build-Windows.cmd。它仅为本次 PowerShell 进程允许执行附带脚本，不更改系统的永久执行策略。
3. 脚本会下载固定提交源码，在桌面新建目录，校验并应用补丁，运行测试，再编译 release。
   你之前成功编译的 Rust MSVC 和 C++ 构建工具即可继续使用；首次下载依赖需要联网。
4. 看到“测试和编译成功”后，资源管理器会打开 target\release。关闭旧程序，备份旧 EXE，复制新的 nekosportsworldtool.exe 到原来的文件夹替换。
5. 不需要把 DLL、rlib、pdb、源码或整个目录发给朋友。分享前保留许可证和修改说明，不分享 config.json、session.json、identity.json、points_cache.json 等个人文件。
   登录态和配置在 Windows 上被当前用户加密，不能直接复制给另一台电脑或另一位用户使用。

本次修改
- 新增提交前的结构校验：拒绝 NaN/无穷数、负累计值、有效值越界、时间整数溢出及无效统计窗口；不根据猜测修改生成数据。
- 自查响应缺失、格式不合法、请求失败时显示“结果未知”，不会伪造 self=null。
- 即使明确返回 self=null，也只显示“本次查询未返回标记”，不声称已通过审核。
- 删除完整解密响应、token 和完整登录会话的常规日志；HTTP 错误不打印响应正文，避免多字节字符截断崩溃。
- Windows 的 config.json 和 session.json 使用当前 Windows 用户的 DPAPI 加密；旧版明文文件成功加载后会自动迁移。
- Windows 加密失败不会退回明文保存。旧文件迁移失败会显示警告；旧备份和历史日志不会自动清除。
- 非 Windows 平台不再记住密码；会话仍为 JSON，通过 Unix 0600 文件权限和 Android 私有目录限制访问，并非加密存储。
- 文件写入改为同目录临时文件及原子替换；保存、删除失败会反馈。
- 自动更新要求来源/平台/文件名匹配、有效 SHA-256 和准确文件大小，拒绝超限、截断、散列不符的下载。
- 解包只接受唯一的目标程序，限制展开大小与条目数；不再根据“最大的 exe”选程序。
- 更新保留 .old 备份。再次更新前需确认当前版本能正常使用，再手动移走旧备份。
- 保留先前 avgPace 按秒/公里输出的修改和离线回归测试。

验证与限制
- Linux 上 cargo test --locked --lib：94 项测试通过（包括 GUI 状态处理）。
- Windows 加密存储模块及其测试通过 x86_64-pc-windows-msvc 目标类型检查；未在此云环境运行 Windows 程序或 DPAPI。
- Build-Windows.cmd 会在你的 Windows 上实际执行测试并编译。包内没有已编译的 Windows EXE。
- 未登录真实账号、未提交任何运动记录、未验证服务端审核。没有确认错误 201 的内部含义。
- 不包含规避检测的修改，不保证记录有效或账号不会被标记。
- 更新散列来自 GitHub HTTPS 元数据，属于完整性校验，不是发布者独立数字签名。旧 Release 无 digest 时会拒绝自动安装。
- 配速修改尚未在运动世界 7.4.20 的真实服务端响应中确认；单元测试仅证明编码和单位转换符合本补丁预期。
- 加密后旧程序不能读取新配置。回退到旧程序需重新登录；不得把凭据备份一并分发。

来源和许可
原项目：https://github.com/YanamiNeko/NekoSportsWorldTool
基础源码：https://github.com/DemaciaForge/NekoSportsWorldTool/tree/2dbbf8ba31b996523c993e48ebdea2962bd4a91a
沿用原项目 CC-BY-NC-4.0，见 LICENSE。此包为修改版本，非原作者发布或背书。
manifest.json 包含每个原始文件和补丁文件的 SHA-256；changes.patch 为可审阅差异；changes/ 为修改后的源码。
这些校验值用于检测传输损坏，不能替代发布者签名。
