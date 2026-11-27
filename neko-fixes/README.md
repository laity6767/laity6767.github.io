# NekoSportsWorldTool 安全性和可靠性补丁

[下载补丁 ZIP](https://github.com/laity6767/laity6767.github.io/raw/refs/heads/neko-fixes/neko-fixes/NekoSportsWorldTool-security-fixes.zip)

解压整个 ZIP，双击 `Build-Windows.cmd`。需要已安装 Rust MSVC 及 C++ 构建工具。脚本在桌面新建源码目录，下载固定版本、校验并应用补丁、运行测试、编译；成功后打开 EXE 目录。

这不是已编译的 Windows EXE。Linux 上 89 项库测试通过；Windows 加密模块通过 Windows 目标类型检查，完整 Windows 测试与编译由附带脚本在本机执行。

修复自查错误被显示为正常、敏感日志、凭据保存、文件写入和更新校验问题；保留此前配速单位修改。不能保证通过平台审核或降低封号概率。详见 [完整说明](README_FIXES.txt)。

ZIP SHA-256：`305db0cc0d538d3506dc081c86df0b12e9815bf35591c1ddf96b448fce60e795`

[原作者项目](https://github.com/YanamiNeko/NekoSportsWorldTool)，[基础提交](https://github.com/DemaciaForge/NekoSportsWorldTool/tree/2dbbf8ba31b996523c993e48ebdea2962bd4a91a)。沿用 [CC-BY-NC-4.0](LICENSE)。此包为修改版本，不代表原作者发布或背书。
