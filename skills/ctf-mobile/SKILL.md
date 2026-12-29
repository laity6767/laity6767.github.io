---
name: ctf-mobile
description: Android APK / iOS 移动安全逆向速查：解包、jadx/apktool 反编译、JNI Native .so、Frida 动态 Hook、Flutter/加壳脱壳与签名绕过（与本地/远端算力工具协同）。
---

# CTF Mobile — 移动安全与 APK 逆向

覆盖 Android APK / DEX / Smali / Native `.so` / Flutter 与 iOS IPA 常见题型。

## 1. 快速分诊与解包

1. 先做容器识别与安全解包（提取 `AndroidManifest.xml`、`.dex`、`lib/*/*.so`、`assets/`、`res/`）：
   - `ctfkit.py unpack challenge.apk --out ctf-work/<cid>/apk_unpacked`
   - 若题目含多处 APK 或需大内存反编译，优先将任务卸载至已启用的远程算力节点（`jadx` / `apktool`）。
2. 首轮高命中检索（先搜再深逆向）：
   - **Java 反编译**：`jadx -d out/ challenge.apk`（Windows 可直接打开 `jadx-gui`；无头批量用 CLI）。
   - **Smali/资源解包**：`apktool d challenge.apk -o apktool_out/`，查 `AndroidManifest.xml` 中 `exported="true"` 的 Activity/Service/Receiver/Provider 与自定义 scheme。
   - **关键字**：`flag`、`ctf`、`key`、`secret`、`token`、`encrypt`、`decrypt`、`AES`、`DES`、`SM4`、`XOR`、`Base64`、`System.loadLibrary`、`native`、`assets/`。
   - **资源与常量**：检查 `resources.arsc`、`res/raw/`、`res/xml/`、`assets/` 中隐藏文件（可能是 SQLite、图片、zip、混淆脚本或 Flutter 资源）。

## 2. Java / Kotlin / Smali 层分析

- 定位入口：`MainActivity.onCreate` → 按钮回调 / `onClick` → 校验函数。
- 注意编译器糖衣：`Kotlin` 协程/lambda、`R8`/`ProGuard` 混淆（可从 `TAG` 日志字符串、异常文本和资源 ID `R$id` 逆推类语义）。
- 查常见绕过点：
  - 硬编码密钥/IV/自定义 Base64 字母表；
  - 签名/包名/证书哈希校验（改 Smali 或 Frida hook `PackageManager.getPackageInfo` / `Signature`）；
  - 模拟器/Root/调试器检测（`Build.FINGERPRINT`、`su` 路径、`/proc/self/status` `TracerPid`）。
- 需要修改逻辑并重打包：`apktool b apktool_out/ -o patched.apk` → `zipalign` → `apksigner`。

## 3. Native `.so` / JNI 逆向

1. 提取目标架构 `.so`（优先 `arm64-v8a` 或 `x86_64`，次选 `armeabi-v7a`）：
   - `ctfkit.py bininfo lib/arm64-v8a/libnative.so` 查看保护项、加密常量、`custom_sections` 与 `antidebug_hints`。
2. 找 JNI 导出与动态注册：
   - 静态注册：`readelf -sW libnative.so | grep Java_`（命名规则 `Java_包名_类名_方法名`）；
   - 动态注册：重点反编译 `JNI_OnLoad`，跟踪 `RegisterNatives` 传入的 `JNINativeMethod` 结构体数组（`{name, signature, fnPtr}`）。
3. 导出伪代码：`ctfkit.py decompile libnative.so --out-dir ctf-work/<cid>/ida`（无头 Hex-Rays F5），或用 Ghidra/r2 分析；注意 `init_array` 中常见反调试与自解密。

## 4. Frida 动态 Hook 与内存观察

仅在目标授权环境/本地模拟器中运行：

```javascript
Java.perform(function () {
  const Cls = Java.use("com.example.app.Checker");
  Cls.verify.implementation = function (inp) {
    console.log("[verify] in =", inp);
    const out = this.verify(inp);
    console.log("[verify] out =", out);
    return out;
  };
});
```

- Native Hook：`Interceptor.attach(Module.findExportByName("libnative.so", "target"), { onEnter(args) {}, onLeave(ret) {} })`。
- SSL Pinning / OkHttp / TrustManager 校验可通过定制 Frida 脚本观察证书链与明文请求。

## 5. 加壳脱壳 / Flutter / React Native / Unity / iOS 速查

| 形态 / 线索 | 首选切入点 |
|---|---|
| `jadx` 几乎只有壳类（`StubApp` / `ProxyApplication` / 360/腾讯/梆梆/爱加密） | 运行期内存 dump DEX（如 `FRIDA-DEXDump` 或 hook `DexFile`/`ClassLoader`），再用 `jadx` 打开转储 DEX |
| `libflutter.so` + `libapp.so` | 识别 Dart/Flutter AOT；用 `blutter` 或符号恢复工具分析 `libapp.so` |
| `assets/index.android.bundle` | React Native（Hermes 字节码用 `hbctool` / `hermes-dec` 反编译） |
| `libil2cpp.so` + `global-metadata.dat` | Unity IL2CPP；用 `Il2CppDumper` 恢复类/方法偏移后导入 IDA/Ghidra |
| `.ipa`（Zip 容器） | 解压 `Payload/*.app/`，查看 `Info.plist`、Mach-O 主二进制（`bininfo`）、`Frameworks/`、`*.nib`/`*.plist` |

## 6. 进阶资料检索

- 详细 APK / WebView / Exported Component / Intent 重定向实战参考本地 `android-pentesting-tricks` 技能。
- 复杂反调试/混淆与 ARM64/WASM 配合 `ctf-reverse`；需要离线专题文档可查 `ctfkit.py kb route "apk"` 或 `ctfkit.py kb search "<关键词>" --source offline_packs`。
