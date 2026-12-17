---
name: mobile-ssl-pinning-bypass
description: >-
  移动端 SSL pinning 绕过——拦截实施证书绑定的 App HTTPS 流量时用。
category: mobile
layer: technique
tags: [technique, mobile, ssl, pinning]
---

# 技能：移动端 SSL Pinning 绕过 — 攻击剧本

> **AI 加载指令**：面向移动平台的 SSL Pinning 绕过专家技术：Android/iOS 绕过（Frida、Objection、Xposed、SSL Kill Switch）、特定框架绕过（Flutter、React Native、Xamarin）、非标准 pinning 故障排查。基础模型常遗漏框架特有 hook 点和多层 pinning 配置。

## 0. 相关路由

- [android-pentesting-tricks](../android-pentesting-tricks/SKILL.md) 更广泛的 Android 测试
- [ios-pentesting-tricks](../ios-pentesting-tricks/SKILL.md) 更广泛的 iOS 测试
- [api-recon](../api-recon/SKILL.md) 流量截获后用于 API 层测试

## 1. SSL PINNING 类型

| Pinning 类型 | 锁定的对象 | 抗性 | 常见于 |
|---|---|---|---|
| 证书 pinning | 精确的叶证书（DER/PEM） | 低（证书轮换即失效） | 遗留应用 |
| 公钥 pinning | Subject Public Key Info | 中（密钥不变时可经受证书续期） | 现代应用 |
| SPKI 哈希 pinning | SPKI 的 SHA-256 | 中（同公钥 pinning） | OkHttp、AFNetworking |
| CA pinning | 中间或根 CA 证书 | 高（该 CA 签发的任意证书都可用） | 企业应用 |
| 多 pin（备用 pin） | 主 pin + 备用 pin | 高（有回退 pin） | 支持 HPKP 的应用 |

判据：TLS 握手先经系统信任存储标准验证，再由应用层提取服务端证书/公钥/SPKI 哈希与内置 pin 比对，不匹配则拒绝连接。需同时绕过标准验证与 pin 比对。

## 2. Android 绕过方法

### 2.1 Frida 通用 SSL 绕过（TrustManager, OkHttp, Volley, Retrofit, Conscrypt）
```javascript
Java.perform(function() {
    try {
        var TMI = Java.use('com.android.org.conscrypt.TrustManagerImpl');
        TMI.verifyChain.implementation = function() { return arguments[0]; };
    } catch(e) {}
    var TrustManager = Java.registerClass({
        name: 'com.bypass.TrustManager',
        implements: [Java.use('javax.net.ssl.X509TrustManager')],
        methods: {
            checkClientTrusted: function() {},
            checkServerTrusted: function() {},
            getAcceptedIssuers: function() { return []; }
        }
    });
    var SSLContext = Java.use('javax.net.ssl.SSLContext');
    SSLContext.init.overload('[Ljavax.net.ssl.KeyManager;',
        '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom')
        .implementation = function(km, tm, sr) { this.init(km, [TrustManager.$new()], sr); };
    try {
        var CP = Java.use('okhttp3.CertificatePinner');
        CP.check.overload('java.lang.String', 'java.util.List').implementation = function() {};
        try { CP['check$okhttp'].implementation = function() {}; } catch(e) {}
    } catch(e) {}
    try {
        var OkHttpClient = Java.use('okhttp3.OkHttpClient$Builder');
        OkHttpClient.certificatePinner.implementation = function(pinner) { return this; };
    } catch(e) {}
    try {
        var HurlStack = Java.use('com.android.volley.toolbox.HurlStack');
        HurlStack.createConnection.implementation = function(url) {
            var conn = this.createConnection(url);
            conn.setHostnameVerifier(Java.use('javax.net.ssl.HttpsURLConnection').getDefaultHostnameVerifier());
            return conn;
        };
    } catch(e) {}
    try {
        var Conscrypt = Java.use('org.conscrypt.ConscryptFileDescriptorSocket');
        Conscrypt.verifyCertificateChain.implementation = function() {};
    } catch(e) {}
    try {
        var AbstractVerifier = Java.use('org.apache.http.conn.ssl.AbstractVerifier');
        AbstractVerifier.verify.overload('java.lang.String', '[Ljava.lang.String;',
            '[Ljava.lang.String;', 'boolean').implementation = function() {};
    } catch(e) {}
    try {
        var HV = Java.use('javax.net.ssl.HttpsURLConnection');
        HV.setDefaultHostnameVerifier.implementation = function(v) {};
    } catch(e) {}
});
```

### 2.2 Objection
```bash
objection -g com.target.app explore --startup-command "android sslpinning disable"
```

### 2.3 Network Security Config（调试覆盖）
```xml
<!-- AndroidManifest.xml: android:networkSecurityConfig="@xml/network_security_config" -->
<network-security-config><base-config><trust-anchors>
<certificates src="system" /><certificates src="user" />
</trust-anchors></base-config></network-security-config>
```
工作流：反编译 APK → 改配置 → 重打包 → 重签名 → 安装。
```bash
apktool d target.apk -o target_dir
apktool b target_dir -o target_patched.apk
zipalign -v 4 target_patched.apk target_aligned.apk
apksigner sign --ks my-key.keystore target_aligned.apk
adb install target_aligned.apk
```

### 2.4 Xposed / LSPosed 模块
| 模块 | 方法 | 作用域 | 需要 Root |
|---|---|---|---|
| JustTrustMe | Hook TrustManager + OkHttp | 按应用 | 是（Xposed） |
| SSLUnpinning | Hook 证书验证 | 按应用 | 是（LSPosed） |
| TrustMeAlready | 全局 TrustManager 绕过 | 系统级 | 是（LSPosed） |

### 2.5 Magisk + 系统 CA 安装（Android 7+ 需系统级信任）
```bash
adb push burp_ca.pem /sdcard/
adb shell
su
mount -o remount,rw /system
cp /sdcard/burp_ca.pem /system/etc/security/cacerts/9a5ba575.0
chmod 644 /system/etc/security/cacerts/9a5ba575.0
mount -o remount,ro /system
openssl x509 -inform PEM -subject_hash_old -in burp_ca.pem | head -1
```
替代：MagiskTrustUserCerts 模块经 overlay 把用户 CA 移到系统 cacerts 目录。

### 2.6 手动反编译 → 打补丁 → 重打包
```bash
jadx -d decompiled/ target.apk
grep -r "CertificatePinner\|X509TrustManager\|checkServerTrusted\|ssl" decompiled/
apktool d target.apk
apktool b target_dir -o patched.apk
# smali: invoke-virtual {checkServerTrusted} → return-void
apksigner sign --ks debug.keystore patched.apk
```

## 3. iOS 绕过方法

### 3.1 Frida（SecTrust Hook）
```javascript
var SecTrustEvaluateWithError = Module.findExportByName('Security', 'SecTrustEvaluateWithError');
Interceptor.attach(SecTrustEvaluateWithError, { onLeave: function(retval) { retval.replace(ptr(1)); } });
var SecTrustEvaluate = Module.findExportByName('Security', 'SecTrustEvaluate');
Interceptor.attach(SecTrustEvaluate, { onLeave: function(retval) { retval.replace(ptr(0)); } });
var SSLHandshake = Module.findExportByName('Security', 'SSLHandshake');
if (SSLHandshake) {
    Interceptor.attach(SSLHandshake, {
        onLeave: function(retval) {
            if (retval.toInt32() === -9807) { retval.replace(ptr(0)); }
        }
    });
}
try {
    ObjC.enumerateLoadedClasses({
        onMatch: function(name) {
            try {
                var methods = ObjC.classes[name].$ownMethods;
                for (var i = 0; i < methods.length; i++) {
                    if (methods[i].indexOf('didReceiveChallenge') !== -1 &&
                        methods[i].indexOf('completionHandler') !== -1) {
                        console.log('[SSL] Found delegate: ' + name + ' ' + methods[i]);
                    }
                }
            } catch(e) {}
        },
        onComplete: function() {}
    });
} catch(e) {}
```

### 3.2 Objection
```bash
objection -g com.target.app explore --startup-command "ios sslpinning disable"
```

### 3.3 SSL Kill Switch 2（越狱插件，Cydia/Sileo 安装 `com.nablac0d3.sslkillswitch2`）
Hook `SecTrustEvaluate`、`SSLHandshake`、`SSLSetSessionOption`、`tls_helper_create_peer_trust`，经 Settings 全局或按应用禁用。

### 3.4 针对特定库的 Hook
| 库 | iOS Hook 点 | Frida 方案 |
|---|---|---|
| AFNetworking | `AFSecurityPolicy.evaluateServerTrust:forDomain:` | 返回 YES |
| Alamofire | `ServerTrustManager.evaluate(_:forHost:)` | 跳过验证 |
| TrustKit | `TSKPinningValidator verifyPublicKeyPin:` | 返回成功 |
| NSURLSession | `URLSession:didReceiveChallenge:completionHandler:` | 以 .useCredential 调用 completionHandler |

### 3.5 手动二进制补丁
```bash
strings decrypted_binary | grep -i "pin\|cert\|trust"
lldb -n TargetApp
(lldb) breakpoint set -n "SecTrustEvaluateWithError"
(lldb) breakpoint command add 1
> thread return 1
> continue
> DONE
```
反汇编定位验证函数，将比较/分支指令替换为 NOP 或无条件通过

## 4. 针对特定框架的绕过

### 4.1 Flutter
Flutter 用 Dart `dart:io`，底层 BoringSSL，Java/ObjC 层标准 hook 无效，须直接 hook BoringSSL：
```javascript
var libflutter = Process.findModuleByName('libflutter.so');  // Android
// var libflutter = Process.findModuleByName('Flutter');       // iOS
// Hook ssl_verify_peer_cert / ssl_crypto_x509_session_verify_cert_chain（签名随版本变化，模式扫描）
var pattern = 'FF C3 ..';
Memory.scan(libflutter.base, libflutter.size, pattern, {
    onMatch: function(address, size) {
        Interceptor.attach(address, { onLeave: function(retval) { retval.replace(ptr(0)); } });
    },
    onComplete: function() {}
});
```
reflutter 工具：`pip install reflutter` → `reflutter target.apk`（输出重定向流量到代理并禁用 BoringSSL 验证的 APK）。

### 4.2 React Native
平台网络栈：Android 上 OkHttp，iOS 上 NSURLSession。Android（Hermes）同为 OkHttp，Hermes JIT 可能需额外处理
```javascript
Java.perform(function() {
    try {
        var CP = Java.use('okhttp3.CertificatePinner');
        CP.check.overload('java.lang.String', 'java.util.List').implementation = function() {};
    } catch(e) { console.log('OkHttp3 not found, trying okhttp2...'); }
    try {
        var CP2 = Java.use('com.squareup.okhttp.CertificatePinner');
        CP2.check.overload('java.lang.String', 'java.util.List').implementation = function() {};
    } catch(e) {}
});
```

### 4.3 Xamarin
pinning 通常经 `ServicePointManager.ServerCertificateValidationCallback` 或自定义 HttpClientHandler。Frida（Mono runtime）hook `mono_runtime_invoke`（`libmonosgen-2.0.so`），或用 Frida Mono bridge 在 CIL 层 hook managed callback；或 Objection 内置支持：
```bash
objection -g com.target.app explore
> android sslpinning disable
```

## 5. Certificate Transparency 与 HPKP

| 技术 | 状态 | 对测试的影响 |
|---|---|---|
| Certificate Transparency (CT) | 活跃，由浏览器强制 | 移动应用很少强制 CT；不构成绕过障碍 |
| HPKP | 已弃用（2018） | 遗留应用可能仍检查；从代理响应中移除该头 |
| Expect-CT 头 | 已弃用（2024） | 对移动测试影响极小 |
| 移动应用中的 CT | 罕见 | 仅 Google 应用通过自定义 CT 检查强制实施 |

## 6. 故障排查

| 现象 | 原因 | 修复 |
|---|---|---|
| 绕过脚本已加载但流量仍失败 | 多层 pinning | hook 所有层：TrustManager + OkHttp + 自定义检查 |
| "需要客户端证书" | 双向 TLS（mTLS） | 从应用包/keychain 提取客户端证书，导入代理 |
| 连接可用但无 HTTP 流量 | 非 HTTP 协议（MQTT、gRPC、WebSocket） | 用 Wireshark 或协议专用代理 |
| 绕过之后应用崩溃 | 反篡改检测到 hook | 先绕过完整性检查，再处理 SSL |
| 代理 CA 不受信任 | Android 7+ 用户 CA 限制 | 将 CA 安装为系统证书（Magisk 模块） |
| Flutter 应用忽略 hook | BoringSSL 未在原生层被 hook | 用 reflutter 或原生 BoringSSL hook |
| 证书链验证超时 | OCSP stapling 不匹配 | 禁用 OCSP 检查或 mock OCSP 响应器 |

诊断步骤：
```bash
adb shell "ls /system/etc/security/cacerts/ | grep $(openssl x509 -subject_hash_old -in ca.pem | head -1)"
# iOS: Settings → General → About → Certificate Trust Settings
# Wireshark: tcp.port == 443 and ip.addr == <device_ip>
frida-ps -U | grep target
frida -U -f com.target.app -l bypass.js --debug
```

## 7. 判据

- Android 有 Root → Frida 通用绕过（§2.1）首选，有效即完成；无效加 Conscrypt + Volley hook；仍失败 → LSPosed + TrustMeAlready（§2.4）→ 系统 CA（§2.5）。无 Root → Debug 版 Network Security Config（§2.3），Release 版反编译+打补丁+重打包（§2.6）。
- iOS 有越狱 → Objection `ios sslpinning disable`（§3.2）首选，有效即完成；无效 → Frida SecTrust hook（§3.1）→ SSL Kill Switch 2（§3.3）→ 特定库 hook（§3.4）。未越狱 → Frida gadget 重签名 hook，或二进制补丁侧载（§3.5）。
- 特定框架：Flutter → reflutter 或 BoringSSL 原生 hook（§4.1）；React Native → 标准平台 hook（§4.2）；Xamarin → Objection 或 Mono runtime hook（§4.3）。
- 绕过生效仍有问题：需客户端证书 → 提取导入代理（§6）；非 HTTP 协议 → 协议专用工具（§6）；应用崩溃 → 先修复反篡改（§6）。
- 全部失败 → 网络层分析（Wireshark/tcpdump）、检查自定义私有协议、iptables + 透明代理。

## 8. 代理设置快速参考

| 代理工具 | 适用场景 | SSL 绕过集成 |
|---|---|---|
| Burp Suite | 完整 HTTP 分析 | 将 CA 导入设备 |
| mitmproxy | 脚本化拦截 | `mitmproxy --set confdir=~/.mitmproxy` |
| Charles Proxy | macOS 原生，易配置 | 内置 CA 安装 |
| Proxyman | macOS/iOS 原生 | 直接支持 iOS 设备 |
| HTTP Toolkit | 快速配置 Android | 自动完成 CA + Frida 绕过 |

```bash
adb shell settings put global http_proxy <host_ip>:8080
adb shell settings put global http_proxy :0
# iOS: Settings → Wi-Fi → Configure Proxy → Manual
```
