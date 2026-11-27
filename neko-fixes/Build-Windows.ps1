# Requires Windows PowerShell 5.1 and Rust MSVC (same toolchain as your last build).
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
$env:Path = (Join-Path $env:USERPROFILE ".cargo\bin") + ";" + $env:Path
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw "未找到 Cargo。请先安装 Rust 并重新打开 PowerShell。"
}
$manifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot "manifest.json") -Raw -Encoding UTF8 | ConvertFrom-Json
$commit = "2dbbf8ba31b996523c993e48ebdea2962bd4a91a"
if ($manifest.commit -ne $commit) { throw "补丁基础版本不符。" }
$desktopDir = [Environment]::GetFolderPath("Desktop")
$destination = Join-Path $desktopDir ("NekoSportsWorldTool-fixed-" + (Get-Date -Format "yyyyMMdd-HHmmss") + "-" + [Guid]::NewGuid().ToString("N").Substring(0,6))
New-Item -ItemType Directory -Path $destination | Out-Null
$archive = Join-Path $destination "original-source.zip"
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
Write-Host "正在下载固定版本源码..."
Invoke-WebRequest -UseBasicParsing -Uri "https://codeload.github.com/DemaciaForge/NekoSportsWorldTool/zip/$commit" -OutFile $archive
Expand-Archive -LiteralPath $archive -DestinationPath $destination
$project = Join-Path $destination ("NekoSportsWorldTool-" + $commit)
# Validate all originals and replacements BEFORE applying any changes.
foreach ($entry in $manifest.files) {
    if ($entry.path -notmatch '^src/[A-Za-z0-9_/]+\.rs$' -or $entry.path.Contains('..')) { throw "补丁路径不合法。" }
    $original = Join-Path $project $entry.path
    $replacement = Join-Path (Join-Path $PSScriptRoot "changes") $entry.path
    if ((Get-FileHash -LiteralPath $replacement -Algorithm SHA256).Hash -ne $entry.patched_sha256) { throw "补丁校验失败：$($entry.path)" }
    if ($null -ne $entry.original_sha256) {
        if ((Get-FileHash -LiteralPath $original -Algorithm SHA256).Hash -ne $entry.original_sha256) { throw "原始源码不符合预期：$($entry.path)" }
    } elseif (Test-Path -LiteralPath $original) { throw "新文件发生冲突：$($entry.path)" }
}
foreach ($entry in $manifest.files) {
    Copy-Item -LiteralPath (Join-Path (Join-Path $PSScriptRoot "changes") $entry.path) -Destination (Join-Path $project $entry.path)
}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot "README_FIXES.txt") -Destination (Join-Path $project "README_FIXES.txt")
Push-Location $project
try {
    Write-Host "运行离线回归测试（首次可能需要下载编译依赖）..."
    & cargo test --locked --lib
    if ($LASTEXITCODE -ne 0) { throw "测试未通过，已停止。请保留上面的错误信息。" }
    Write-Host "正在编译 Windows 程序..."
    & cargo build --locked --release
    if ($LASTEXITCODE -ne 0) { throw "编译失败。请保留上面的错误信息。" }
} finally { Pop-Location }
$releaseDir = Join-Path $project "target\release"
$exe = Join-Path $releaseDir "nekosportsworldtool.exe"
if (-not (Test-Path -LiteralPath $exe)) { throw "没有找到编译后的 EXE。" }
Write-Host "测试和编译成功。新程序：$exe" -ForegroundColor Green
Write-Host "关闭旧程序后，备份旧 EXE，再将新 EXE 复制到原来的程序文件夹。不要分享账号配置文件。"
Start-Process explorer.exe -ArgumentList ('"' + $releaseDir + '"')
