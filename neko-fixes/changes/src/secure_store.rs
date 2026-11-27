//! Local persistence: Windows DPAPI; Unix owner-only files. Never fall back to
//! plaintext when Windows encryption fails. Temporary files are replaced atomically.
use serde::{de::DeserializeOwned, Serialize};
use std::path::Path;

pub fn write_json<T: Serialize>(path: &Path, value: &T, sensitive: bool) -> Result<(), String> {
    let plain = serde_json::to_vec_pretty(value).map_err(|_| "本地数据序列化失败")?;
    let bytes = encode(&plain, sensitive)?;
    atomic_write(path, &bytes)
}

pub fn read_json<T: DeserializeOwned>(path: &Path, sensitive: bool) -> Result<T, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("读取本地配置失败: {e}"))?;
    let plain = decode(&bytes, sensitive)?;
    serde_json::from_slice(&plain).map_err(|_| "本地配置格式错误或版本不兼容".into())
}

#[cfg(not(windows))]
fn encode(plain: &[u8], _: bool) -> Result<Vec<u8>, String> { Ok(plain.to_vec()) }
#[cfg(not(windows))]
fn decode(bytes: &[u8], _: bool) -> Result<Vec<u8>, String> {
    if serde_json::from_slice::<serde_json::Value>(bytes).ok()
        .and_then(|v| v.get("storage").cloned()).is_some() {
        return Err("该配置使用 Windows 用户加密，请在本机重新登录".into());
    }
    Ok(bytes.to_vec())
}

#[cfg(windows)]
fn encode(plain: &[u8], sensitive: bool) -> Result<Vec<u8>, String> {
    use base64::Engine;
    if !sensitive { return Ok(plain.to_vec()); }
    let protected = dpapi(plain, true)?;
    serde_json::to_vec(&serde_json::json!({
        "storage": "windows-dpapi-v1",
        "payload": base64::engine::general_purpose::STANDARD.encode(protected)
    })).map_err(|_| "加密配置序列化失败".into())
}

#[cfg(windows)]
fn decode(bytes: &[u8], sensitive: bool) -> Result<Vec<u8>, String> {
    use base64::Engine;
    if !sensitive { return Ok(bytes.to_vec()); }
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| "配置格式错误")?;
    // Legacy plaintext is migrated by the model layer after a successful parse.
    let Some(storage) = value.get("storage") else { return Ok(bytes.to_vec()); };
    if storage.as_str() != Some("windows-dpapi-v1") { return Err("不支持的加密配置版本".into()); }
    let payload = value.get("payload").and_then(|p| p.as_str()).ok_or("加密配置缺少内容")?;
    let protected = base64::engine::general_purpose::STANDARD.decode(payload)
        .map_err(|_| "加密配置内容损坏")?;
    dpapi(&protected, false)
}

#[cfg(windows)]
fn dpapi(bytes: &[u8], protect: bool) -> Result<Vec<u8>, String> {
    use std::ffi::c_void;
    #[repr(C)]
    struct Blob { len: u32, data: *mut u8 }
    #[link(name = "Crypt32")]
    extern "system" {
        fn CryptProtectData(input: *const Blob, description: *const u16,
            entropy: *const Blob, reserved: *mut c_void, prompt: *mut c_void,
            flags: u32, output: *mut Blob) -> i32;
        fn CryptUnprotectData(input: *const Blob, description: *mut *mut u16,
            entropy: *const Blob, reserved: *mut c_void, prompt: *mut c_void,
            flags: u32, output: *mut Blob) -> i32;
    }
    #[link(name = "Kernel32")]
    extern "system" { fn LocalFree(memory: *mut c_void) -> *mut c_void; }
    let input = Blob { len: bytes.len().try_into().map_err(|_| "配置过大")?, data: bytes.as_ptr() as *mut u8 };
    let mut output = Blob { len: 0, data: std::ptr::null_mut() };
    // DPAPI owns the returned allocation; flags=1 forbids interactive prompts and
    // deliberately does not set CRYPTPROTECT_LOCAL_MACHINE (current user only).
    let ok = unsafe {
        if protect {
            CryptProtectData(&input, std::ptr::null(), std::ptr::null(),
                std::ptr::null_mut(), std::ptr::null_mut(), 1, &mut output)
        } else {
            CryptUnprotectData(&input, std::ptr::null_mut(), std::ptr::null(),
                std::ptr::null_mut(), std::ptr::null_mut(), 1, &mut output)
        }
    };
    if ok == 0 { return Err("Windows 凭据加解密失败，请使用原 Windows 用户或重新登录".into()); }
    let result = if output.len == 0 { Vec::new() } else {
        unsafe { std::slice::from_raw_parts(output.data, output.len as usize) }.to_vec()
    };
    unsafe { LocalFree(output.data.cast()); }
    Ok(result)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let temp = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| -> Result<(), String> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)] {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp).map_err(|e| format!("创建配置临时文件失败: {e}"))?;
        file.write_all(bytes).map_err(|e| format!("写入配置失败: {e}"))?;
        file.sync_all().map_err(|e| format!("配置落盘失败: {e}"))?;
        drop(file);
        replace_file(&temp, path).map_err(|e| format!("替换配置失败（原文件保留）: {e}"))
    })();
    if result.is_err() { let _ = std::fs::remove_file(&temp); }
    result
}

#[cfg(not(windows))]
fn replace_file(from: &Path, to: &Path) -> std::io::Result<()> { std::fs::rename(from, to) }
#[cfg(windows)]
fn replace_file(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "Kernel32")]
    extern "system" { fn MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> i32; }
    let from: Vec<u16> = from.as_os_str().encode_wide().chain(Some(0)).collect();
    let to: Vec<u16> = to.as_os_str().encode_wide().chain(Some(0)).collect();
    // REPLACE_EXISTING | WRITE_THROUGH; same-directory temp stays on the same volume.
    if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 1 | 8) } == 0 {
        Err(std::io::Error::last_os_error())
    } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn atomic_overwrite_and_failed_replace_preserve_existing_files() {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        write_json(&path, &"first", true).unwrap();
        write_json(&path, &"second", true).unwrap();
        assert_eq!(read_json::<String>(&path, true).unwrap(), "second");
        #[cfg(unix)] {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let blocked = dir.join("blocked");
        std::fs::create_dir(&blocked).unwrap();
        std::fs::write(blocked.join("keep"), "original").unwrap();
        assert!(write_json(&blocked, &"replacement", true).is_err());
        assert_eq!(std::fs::read_to_string(blocked.join("keep")).unwrap(), "original");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }
    #[cfg(windows)]
    #[test]
    fn dpapi_protects_and_rejects_corruption() {
        let original = br#"{"password":"test-password-only"}"#;
        let encoded = encode(original, true).unwrap();
        assert!(!String::from_utf8_lossy(&encoded).contains("test-password-only"));
        assert_eq!(decode(&encoded, true).unwrap(), original);
        assert!(decode(br#"{"storage":"windows-dpapi-v1","payload":"YWJj"}"#, true).is_err());
    }
}
