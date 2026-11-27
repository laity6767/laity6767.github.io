//! 自动更新：GitHub Release 检查 / 下载 / 解包 / 自替换。
//!
//! 桌面产物（win zip / mac tar.gz / linux tar.gz ×2）只查上游仓库；
//! Android 查上游 + fork 两个仓库（上游发 APK 前先落在 fork，发了则
//! 自动取更新的那个），取带 APK 资产且版本最新的 Release。
//! NSWT_UPDATE_REPO 环境变量可强制指定仓库（测试用）。
//! 版本号 / 重启 / 安装的平台差异见 platform.rs。

use crate::api::client::{make_agent, ureq_err};
use std::io::Read;
use sha2::{Digest, Sha256};
const MAX_DOWNLOAD: u64 = 128 * 1024 * 1024;
const MAX_EXPANDED: u64 = 256 * 1024 * 1024;
const MAX_ENTRIES: usize = 4096;

pub const REPO_UPSTREAM: &str = "YanamiNeko/NekoSportsWorldTool";
pub const REPO_FORK: &str = "hb-degithub/NekoSportsWorldTool";

const UA: &str = concat!("NekoSportsWorldTool/", env!("CARGO_PKG_VERSION"));

/// Android 更新包落盘文件名（私有目录，ApkProvider 只暴露这一个文件）。
pub const APK_NAME: &str = "update.apk";

/// 检查更新要查询的仓库（按序）。
fn repos() -> Vec<String> {
    if let Ok(r) = std::env::var("NSWT_UPDATE_REPO") {
        if !r.trim().is_empty() {
            return vec![r.trim().to_string()];
        }
    }
    #[cfg(target_os = "android")]
    let list = [REPO_UPSTREAM, REPO_FORK];
    #[cfg(not(target_os = "android"))]
    let list = [REPO_UPSTREAM];
    list.iter().map(|s| s.to_string()).collect()
}

/// 当前平台对应的 Release 资产名；无匹配产物的平台返回 None。
pub fn asset_name() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => Some("NekoSportsWorldTool-win-x64.zip"),
        ("macos", "aarch64") => Some("NekoSportsWorldTool-macos-arm64.tar.gz"),
        ("linux", "x86_64") => Some("NekoSportsWorldTool-linux-x64.tar.gz"),
        ("linux", "aarch64") => Some("NekoSportsWorldTool-linux-aarch64.tar.gz"),
        ("android", "aarch64") => Some("NekoSportsWorldTool-android-arm64.apk"),
        _ => None,
    }
}

/// 当前程序版本（platform.rs：桌面读 Cargo，Android 读 manifest versionName）。
pub fn current_version() -> String {
    crate::platform::version_name()
}

/// Release 摘要（GUI / CLI 共用，经 channel JSON 传递）。
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ReleaseInfo {
    pub repo: String,
    pub tag: String,
    pub title: String,
    pub notes: String,
    pub asset_name: String,
    pub asset_url: String,
    pub asset_size: u64,
    /// GitHub-provided SHA-256 integrity digest, not an author signature.
    #[serde(default)]
    pub asset_digest: Option<String>,
}

/// 检查最新 Release；比当前新返回 Some，已是最新返回 None。
/// 多仓库（Android）时取带资产且版本最新的候选。
pub fn check_latest(log: &mut dyn FnMut(&str)) -> Result<Option<ReleaseInfo>, String> {
    let want = asset_name().ok_or_else(|| "当前平台没有对应的发布产物，无法自动更新".to_string())?;
    let current = current_version();
    let mut best: Option<ReleaseInfo> = None;
    let mut last_err: Option<String> = None;
    for repo in repos() {
        match fetch_release(&repo, want, log) {
            Ok(Some(rel)) => {
                if best.as_ref().map(|b| is_newer(&b.tag, &rel.tag)).unwrap_or(true) {
                    best = Some(rel);
                }
            }
            Ok(None) => {}
            Err(e) => {
                log(&format!("[update] {repo}: {e}"));
                last_err = Some(e);
            }
        }
    }
    match best {
        Some(rel) => {
            if is_newer(&current, &rel.tag) {
                log(&format!(
                    "√ [update] {} 最新 {}（当前 v{}，{:.1} MB）",
                    rel.repo,
                    rel.tag,
                    current,
                    rel.asset_size as f64 / 1024.0 / 1024.0
                ));
                Ok(Some(rel))
            } else {
                log(&format!("√ [update] 已是最新版本（v{current}）"));
                Ok(None)
            }
        }
        None => Err(last_err.unwrap_or_else(|| "更新源没有可用的发布资产".into())),
    }
}

/// 拉取单仓库最新 Release 并匹配资产；Release 存在但无匹配资产 → Ok(None)。
fn fetch_release(repo: &str, want: &str, log: &mut dyn FnMut(&str)) -> Result<Option<ReleaseInfo>, String> {
    if !valid_repo(repo) { return Err("更新仓库名称格式不合法".into()); }
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let resp = make_agent()
        .get(&url)
        .set("User-Agent", UA)
        .set("Accept", "application/vnd.github+json")
        .call()
        .map_err(ureq_err)?;
    let mut text = String::new();
    resp.into_reader().take(2 * 1024 * 1024 + 1).read_to_string(&mut text)
        .map_err(|_| "读取 Release 失败")?;
    if text.len() > 2 * 1024 * 1024 { return Err("Release 响应过大".into()); }
    let v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("解析 Release 失败: {e}"))?;
    let tag = v.get("tag_name").and_then(|x| x.as_str()).unwrap_or("").to_string();
    if tag.is_empty() {
        return Err("Release 缺少 tag".into());
    }
    let Some(asset) = pick_asset(&v, want) else {
        return Ok(None);
    };
    log(&format!("[update] {repo} 最新 {tag}，匹配资产 {}", asset.name));
    Ok(Some(ReleaseInfo {
        repo: repo.to_string(),
        tag,
        title: v.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        notes: v.get("body").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        asset_name: asset.name,
        asset_url: asset.url,
        asset_size: asset.size,
        asset_digest: asset.digest,
    }))
}

struct AssetPick {
    name: String,
    url: String,
    size: u64,
    digest: Option<String>,
}

/// 所有平台都要求精确匹配资产名，避免选错架构或其他安装包。
fn pick_asset(v: &serde_json::Value, want: &str) -> Option<AssetPick> {
    let assets = v.get("assets")?.as_array()?;
    let find = |pred: &dyn Fn(&str) -> bool| -> Option<AssetPick> {
        assets.iter().find_map(|a| {
            let name = a.get("name")?.as_str()?;
            if !pred(name) {
                return None;
            }
            Some(AssetPick {
                name: name.to_string(),
                url: a.get("browser_download_url")?.as_str()?.to_string(),
                size: a.get("size")?.as_u64().unwrap_or(0),
                digest: a.get("digest").and_then(|v| v.as_str()).map(str::to_string),
            })
        })
    };
    find(&|n| n == want)
}

/// 版本比较：剥 v 前缀按点分段数字比较；主版本相同时 -android.N 后缀大的更新。
pub fn is_newer(current: &str, latest: &str) -> bool {
    let (c_base, c_rev) = split_rev(current);
    let (l_base, l_rev) = split_rev(latest);
    if c_base != l_base {
        return l_base > c_base;
    }
    l_rev > c_rev
}

/// "v0.2.5-android.3" → ([0,2,5], Some(3))。
fn split_rev(v: &str) -> (Vec<u64>, Option<u64>) {
    let v = v.trim().trim_start_matches(['v', 'V']);
    let (base, rev) = match v.split_once('-') {
        Some((b, r)) => (b, r.rsplit('.').next().and_then(|n| n.parse().ok())),
        None => (v, None),
    };
    let segs = base.split('.').map(|s| s.parse::<u64>().unwrap_or(0)).collect();
    (segs, rev)
}

fn valid_repo(repo: &str) -> bool {
    let parts: Vec<_> = repo.split('/').collect();
    parts.len() == 2 && parts.iter().all(|p| !p.is_empty() && *p != "." && *p != ".."
        && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)))
}

fn expected_digest(rel: &ReleaseInfo) -> Result<String, String> {
    if !valid_repo(&rel.repo) || rel.tag.is_empty()
        || !rel.tag.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        || rel.tag == "." || rel.tag == ".." {
        return Err("更新来源或版本标识不合法".into());
    }
    if asset_name() != Some(rel.asset_name.as_str()) {
        return Err("更新包不匹配当前平台".into());
    }
    let expected_url = format!("https://github.com/{}/releases/download/{}/{}",
        rel.repo, rel.tag, rel.asset_name);
    if rel.asset_url != expected_url { return Err("更新地址与发布来源不一致".into()); }
    if rel.asset_size == 0 || rel.asset_size > MAX_DOWNLOAD {
        return Err("更新包大小未知或超过 128 MiB 限制".into());
    }
    let digest = rel.asset_digest.as_deref().and_then(|s| s.strip_prefix("sha256:"))
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or("发布方未提供有效 SHA-256，已停止自动安装；请从可信来源手动核验")?;
    Ok(digest.to_ascii_lowercase())
}

fn read_verified(mut reader: impl Read, size: u64, digest: &str,
    mut progress: impl FnMut(u64, Option<u64>)) -> Result<Vec<u8>, String> {
    if size == 0 || size > MAX_DOWNLOAD { return Err("更新包大小不合法".into()); }
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 65536];
    loop {
        let n = reader.read(&mut chunk).map_err(|_| "下载中断")?;
        if n == 0 { break; }
        if bytes.len() as u64 + n as u64 > size { return Err("下载内容超出声明大小，已停止".into()); }
        bytes.extend_from_slice(&chunk[..n]);
        progress(bytes.len() as u64, Some(size));
    }
    if bytes.len() as u64 != size { return Err("下载文件不完整，已停止安装".into()); }
    if format!("{:x}", Sha256::digest(&bytes)) != digest {
        return Err("更新包 SHA-256 不匹配，已停止安装".into());
    }
    Ok(bytes)
}

/// Only verified bytes reach extraction/replacement. HTTPS metadata digest proves
/// transfer integrity, not independent publisher authenticity.
pub fn download(rel: &ReleaseInfo, progress: impl FnMut(u64, Option<u64>)) -> Result<Vec<u8>, String> {
    let digest = expected_digest(rel)?;
    let agent = ureq::AgentBuilder::new().https_only(true)
        .timeout(std::time::Duration::from_secs(300)).build();
    let resp = agent.get(&rel.asset_url).set("User-Agent", UA).call().map_err(ureq_err)?;
    if let Some(length) = resp.header("Content-Length") {
        if length.parse::<u64>().ok() != Some(rel.asset_size) {
            return Err("下载长度与 Release 元数据不一致".into());
        }
    }
    read_verified(resp.into_reader(), rel.asset_size, &digest, progress)
}

/// 只解出唯一、名称匹配的普通程序文件，并限制展开大小与条目数。
#[cfg(not(target_os = "android"))]
pub fn extract(asset_name: &str, bytes: &[u8]) -> Result<Vec<u8>, String> {
    if asset_name.ends_with(".zip") {
        extract_zip(bytes)
    } else if asset_name.ends_with(".tar.gz") || asset_name.ends_with(".tgz") {
        extract_tar_gz(bytes)
    } else if asset_name.ends_with(".apk") {
        Ok(bytes.to_vec())
    } else {
        Err(format!("不支持的发布包格式：{asset_name}"))
    }
}

/// Android 无需解包（APK 整包交给系统安装器）。
#[cfg(target_os = "android")]
pub fn extract(asset_name: &str, bytes: &[u8]) -> Result<Vec<u8>, String> {
    if asset_name.ends_with(".apk") {
        Ok(bytes.to_vec())
    } else {
        Err(format!("不支持的发布包格式：{asset_name}"))
    }
}

#[cfg(not(target_os = "android"))]
fn extract_zip(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes))
        .map_err(|e| format!("zip 打开失败: {e}"))?;
    let mut best: Option<Vec<u8>> = None;
    if zip.len() > MAX_ENTRIES { return Err("zip 条目数过多".into()); }
    let mut total = 0u64;
    for i in 0..zip.len() {
        let mut f = zip.by_index(i).map_err(|e| format!("zip 读取失败: {e}"))?;
        if f.is_dir() {
            continue;
        }
        total = total.checked_add(f.size()).ok_or("zip 展开大小溢出")?;
        if total > MAX_EXPANDED { return Err("zip 展开大小超限".into()); }
        let Some(path) = f.enclosed_name() else { return Err("zip 含不安全路径".into()); };
        if path.file_name().and_then(|n| n.to_str()) != Some("nekosportsworldtool.exe") { continue; }
        if f.is_symlink() { return Err("程序文件不能是符号链接".into()); }
        if best.is_some() { return Err("zip 包含多个同名程序，已拒绝".into()); }
        let mut out = Vec::new();
        (&mut f).take(MAX_EXPANDED + 1).read_to_end(&mut out).map_err(|_| "zip 解压失败")?;
        if out.is_empty() || out.len() as u64 > MAX_EXPANDED || out.len() as u64 != f.size() {
            return Err("zip 程序大小异常".into());
        }
        best = Some(out);
    }
    best.ok_or_else(|| "zip 内未找到程序文件".into())
}

#[cfg(not(target_os = "android"))]
fn extract_tar_gz(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let gz = flate2::read::GzDecoder::new(bytes);
    let mut tar = tar::Archive::new(gz.take(MAX_EXPANDED + 1));
    let mut best: Option<Vec<u8>> = None;
    let mut entries = tar.entries().map_err(|e| format!("tar 打开失败: {e}"))?;
    let mut count = 0;
    let mut expanded = 0u64;
    while let Some(entry) = entries.next() {
        count += 1;
        if count > MAX_ENTRIES { return Err("tar 条目数过多".into()); }
        let mut e = entry.map_err(|e| format!("tar 读取失败: {e}"))?;
        expanded = expanded.checked_add(e.size()).ok_or("tar 展开大小溢出")?;
        if expanded > MAX_EXPANDED { return Err("tar 展开大小超限".into()); }
        if !e.header().entry_type().is_file() {
            continue;
        }
        let path = e.path().map_err(|e| format!("tar 路径异常: {e}"))?;
        if path.file_name().and_then(|n| n.to_str()) != Some("nekosportsworldtool") {
            continue;
        }
        if best.is_some() { return Err("tar 包含多个同名程序，已拒绝".into()); }
        let expected = e.size();
        let mut out = Vec::new();
        (&mut e).take(MAX_EXPANDED + 1).read_to_end(&mut out).map_err(|_| "tar 解压失败")?;
        if out.is_empty() || out.len() as u64 != expected || out.len() as u64 > MAX_EXPANDED {
            return Err("tar 程序大小异常".into());
        }
        best = Some(out);
    }
    best.ok_or_else(|| "tar.gz 内未找到程序文件".into())
}

/// 自替换：新二进制落 .new → 当前程序改名 .old（Windows 允许重命名运行中的
/// exe）→ .new 转正；失败回滚。保留旧版备份，下一次更新前由用户处理。
#[cfg(not(target_os = "android"))]
pub fn apply(binary: &[u8]) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("无法定位自身路径: {e}"))?;
    apply_at(&exe, binary)
}

#[cfg(not(target_os = "android"))]
fn apply_at(exe: &std::path::Path, binary: &[u8]) -> Result<(), String> {
    let dir = exe.parent().ok_or("无法定位 exe 目录")?;
    let file = exe.file_name().and_then(|n| n.to_str()).ok_or("exe 文件名异常")?;
    let new = dir.join(format!("{file}.new"));
    let old = dir.join(format!("{file}.old"));
    if binary.is_empty() || binary.len() as u64 > MAX_EXPANDED { return Err("更新程序大小不合法".into()); }
    if old.exists() { return Err("存在上次更新的 .old 备份，请确认当前版本可用后手动移走备份再更新".into()); }
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&new)
            .map_err(|e| format!("写入更新文件失败（目录可能只读）: {e}"))?;
        f.write_all(binary).map_err(|e| format!("写入更新内容失败: {e}"))?;
        f.sync_all().map_err(|e| format!("落盘失败: {e}"))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("设置执行权限失败: {e}"))?;
    }
    std::fs::rename(&exe, &old).map_err(|e| {
        let _ = std::fs::remove_file(&new);
        format!("无法移动当前程序（可能被占用）: {e}")
    })?;
    if let Err(e) = std::fs::rename(&new, &exe) {
        if let Err(rollback) = std::fs::rename(&old, &exe) {
            return Err(format!("替换失败: {e}；回滚失败: {rollback}；旧程序保留于 {}", old.display()));
        }
        return Err(format!("替换程序失败，已恢复旧版: {e}"));
    }
    Ok(())
}

/// 仅清理未应用的临时文件；绝不在启动时删除旧版备份。
pub fn cleanup_residue() {
    let Ok(exe) = std::env::current_exe() else { return };
    let Some(dir) = exe.parent() else { return };
    let Some(file) = exe.file_name().and_then(|n| n.to_str()) else { return };
    for suffix in [".new"] {
        let _ = std::fs::remove_file(dir.join(format!("{file}{suffix}")));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release_fixture(bytes: &[u8]) -> ReleaseInfo {
        let name = asset_name().unwrap();
        ReleaseInfo {
            repo: REPO_UPSTREAM.into(), tag: "v0.3.1".into(), title: String::new(), notes: String::new(),
            asset_name: name.into(),
            asset_url: format!("https://github.com/{REPO_UPSTREAM}/releases/download/v0.3.1/{name}"),
            asset_size: bytes.len() as u64,
            asset_digest: Some(format!("sha256:{:x}", Sha256::digest(bytes))),
        }
    }

    #[test]
    fn update_rejects_missing_digest_wrong_source_platform_or_size() {
        let original = release_fixture(b"test-only-package");
        assert!(expected_digest(&original).is_ok());
        let mut bad = original.clone(); bad.asset_digest = None;
        assert!(expected_digest(&bad).is_err());
        let mut bad = original.clone(); bad.asset_digest = Some("sha256:invalid".into());
        assert!(expected_digest(&bad).is_err());
        let mut bad = original.clone(); bad.asset_url = bad.asset_url.replace("https:", "http:");
        assert!(expected_digest(&bad).is_err());
        let mut bad = original.clone(); bad.repo = "../../other".into();
        assert!(expected_digest(&bad).is_err());
        let mut bad = original.clone(); bad.asset_name = "other.zip".into();
        assert!(expected_digest(&bad).is_err());
        let mut bad = original.clone(); bad.asset_url.push_str("?redirect=other");
        assert!(expected_digest(&bad).is_err());
        for size in [0, MAX_DOWNLOAD + 1] {
            let mut bad = original.clone(); bad.asset_size = size;
            assert!(expected_digest(&bad).is_err());
        }
    }

    #[test]
    fn verifies_download_before_extraction_and_rejects_tampering_or_truncation() {
        let good = b"test-only-package";
        let rel = release_fixture(good);
        let digest = expected_digest(&rel).unwrap();
        assert_eq!(read_verified(&good[..], rel.asset_size, &digest, |_, _| {}).unwrap(), good);
        for content in [&good[..good.len()-1], &b"test-only-packagE"[..], &b"test-only-package-too-long"[..]] {
            assert!(read_verified(content, rel.asset_size, &digest, |_, _| {}).is_err());
        }
    }

    #[cfg(not(target_os = "android"))]
    fn zip_fixture(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, bytes) in entries {
            zip.start_file(*name, zip::write::SimpleFileOptions::default()).unwrap();
            std::io::Write::write_all(&mut zip, bytes).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn rejects_ambiguous_or_wrong_executable_in_archive() {
        let bytes = zip_fixture(&[("unrelated.exe", b"much larger unrelated binary"),
            ("target/nekosportsworldtool.exe", b"expected")]);
        assert_eq!(extract_zip(&bytes).unwrap(), b"expected");
        assert!(extract_zip(&zip_fixture(&[("unrelated.exe", b"wrong")])).is_err());
        assert!(extract_zip(&zip_fixture(&[("a/nekosportsworldtool.exe", b"one"),
            ("b/nekosportsworldtool.exe", b"two")])).is_err());
        assert!(extract_zip(&zip_fixture(&[("nekosportsworldtool.exe", b"")])).is_err());
        assert!(extract_zip(&zip_fixture(&[("../nekosportsworldtool.exe", b"bad")])).is_err());
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn replacement_keeps_backup_and_refuses_to_overwrite_it() {
        let dir = std::env::temp_dir().join(format!("neko-update-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let exe = dir.join("program.exe");
        let old = dir.join("program.exe.old");
        std::fs::write(&exe, b"original").unwrap();
        apply_at(&exe, b"replacement").unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"replacement");
        assert_eq!(std::fs::read(&old).unwrap(), b"original");
        assert!(apply_at(&exe, b"second-replacement").is_err());
        assert_eq!(std::fs::read(&old).unwrap(), b"original");
        assert_eq!(std::fs::read(&exe).unwrap(), b"replacement");
        assert!(!dir.join("program.exe.new").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn version_compare() {
        assert!(is_newer("0.2.5", "v0.2.6"));
        assert!(is_newer("0.2.9", "v0.3.0"));
        assert!(is_newer("0.2.9", "v0.10.0"));
        assert!(!is_newer("0.2.5", "v0.2.5"));
        assert!(!is_newer("0.2.6", "v0.2.5"));
        // android 后缀序号
        assert!(is_newer("0.2.5-android.3", "v0.2.5-android.4"));
        assert!(!is_newer("0.2.5-android.4", "v0.2.5-android.4"));
        assert!(is_newer("0.2.5", "v0.2.6-android.1"));
        assert!(is_newer("0.2.5-android.99", "v0.2.6-android.1"));
        // 位数不同 / 前后空格
        assert!(is_newer("0.2", "v0.2.1"));
        assert!(!is_newer(" 0.2.5 ", "v0.2.5"));
    }

    #[test]
    fn asset_pick_requires_exact_name() {
        let mk = |names: &[&str]| {
            serde_json::json!({
                "assets": names.iter().map(|n| serde_json::json!({
                    "name": n,
                    "size": 100,
                    "browser_download_url": format!("https://x/{n}"),
                })).collect::<Vec<_>>(),
            })
        };
        let exact = pick_asset(&mk(&["NekoSportsWorldTool-win-x64.zip", "other.txt"]), "NekoSportsWorldTool-win-x64.zip");
        assert_eq!(exact.unwrap().name, "NekoSportsWorldTool-win-x64.zip");
        // 桌面产物必须精确匹配
        assert!(pick_asset(&mk(&["wrong.zip"]), "NekoSportsWorldTool-win-x64.zip").is_none());
        assert!(pick_asset(&mk(&["app-arm64.apk", "plain.apk"]), "NekoSportsWorldTool-android-arm64.apk").is_none());
        assert!(pick_asset(&mk(&["NekoSportsWorldTool-android-arm64.apk"]), "NekoSportsWorldTool-android-arm64.apk").is_some());
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn extract_zip_nested_exe() {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut buf);
            let opt = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            w.start_file("target/x86_64-pc-windows-msvc/release/nekosportsworldtool.exe", opt).unwrap();
            std::io::Write::write_all(&mut w, b"BIN_CONTENT").unwrap();
            w.start_file("readme.txt", opt).unwrap();
            std::io::Write::write_all(&mut w, b"ignore").unwrap();
            w.finish().unwrap();
        }
        let bytes = buf.into_inner();
        assert_eq!(extract_zip(&bytes).unwrap(), b"BIN_CONTENT");
        assert_eq!(extract("NekoSportsWorldTool-win-x64.zip", &bytes).unwrap(), b"BIN_CONTENT");
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn extract_tar_gz_root_binary() {
        let mut bytes = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut bytes, flate2::Compression::default());
            let mut tar = tar::Builder::new(gz);
            let mut hdr = tar::Header::new_gnu();
            let content: &[u8] = b"BIN_CONTENT";
            hdr.set_size(content.len() as u64);
            hdr.set_mode(0o755);
            hdr.set_cksum();
            tar.append_data(&mut hdr, "nekosportsworldtool", content).unwrap();
            let gz = tar.into_inner().unwrap();
            gz.finish().unwrap();
        }
        assert_eq!(extract_tar_gz(&bytes).unwrap(), b"BIN_CONTENT");
        assert_eq!(extract("NekoSportsWorldTool-linux-x64.tar.gz", &bytes).unwrap(), b"BIN_CONTENT");
    }
}
