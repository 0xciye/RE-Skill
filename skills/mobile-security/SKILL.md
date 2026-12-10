---
name: mobile-security
description: "Analyze Android (APK/AAB/DEX/smali, JNI, Flutter, Hermes, Zygisk, Magisk/KernelSU/APatch, SELinux, GKI/eBPF), iOS (IPA, ObjC/Logos, sideloading), and HarmonyOS (.abc) packages, Frida instrumentation, Play Integrity/App Attest verification, and mobile Network Security Config. Route shared Unity/Unreal object models to game-engine and deep native .so reversing to reverse-engineering."
---

# Mobile Application and Game Security

## Goal

Inspect Android, iOS, and HarmonyOS packages, runtime hooks, privilege layers, attestation flows, and network trust configurations while keeping package signing, root indicators, remote attestation, and server authorization strictly separate.

## When to use

- Unpacking, fingerprinting, decompiling, or smali-patching Android APKs/AABs (`apktool`, `jadx`, `apksigner`, `APKiD`) and auditing manifests, exported components, intents, WebViews, Firebase configs, or JNI bridges.
- Identifying mobile-specific app runtimes (Flutter/Dart snapshots, React Native/Hermes bytecode, HarmonyOS `.abc`) or locating Unity/Unreal mobile binaries (`libil2cpp.so`, `UnityFramework`, `libUE4.so`).
- Setting up and running Frida hooks (Java/native/objection), Zygisk modules, or native mobile hook libraries (`And64InlineHook`, `xHook`, `Dobby`, `Substrate`), or analyzing Android kernel/GKI `vendor_dlkm` and eBPF tooling (`stackplz`, `eDBG`, `tracee`).
- Reviewing iOS IPAs (Mach-O, decryption, `class-dump`, Logos/Theos, sideloading, H5GG).
- Evaluating root/jailbreak frameworks (Magisk, KernelSU, APatch), SELinux confinement, Play Integrity, Hardware Keystore/StrongBox, Apple App Attest, and Android `NetworkSecurityConfig` / TLS trust.
- **Route elsewhere:** detailed Unity IL2CPP/Mono and Unreal object models & SDK dumping → [game-engine](../game-engine/SKILL.md); deep ARM64/ELF `.so` or Mach-O disassembly and input-to-sink vuln tracing → [reverse-engineering](../reverse-engineering/SKILL.md); IAP receipts, backend entitlement authz, and replays → [game-server-security](../game-server-security/SKILL.md); CI/release build provenance → [game-supply-chain-security](../game-supply-chain-security/SKILL.md); malware triage/YARA/IoCs on suspicious APKs → [malware-analysis](../malware-analysis/SKILL.md); disputed attestation or stealth claims → [research-rigor](../research-rigor/SKILL.md).

## Instructions

### 1. Record environment baseline and trust layers

Before inspecting artifacts, log: device model/emulator (LDPlayer, BlueStacks, NoxPlayer, MEmu, AVD, Waydroid), OS build, ABI (`arm64-v8a`, `armeabi-v7a`, `x86_64`), package SHA-256, signer cert + APK Signature Scheme version (`v1` JAR `META-INF/`, `v2` whole-APK, `v3` key rotation, `v4` incremental), entitlements/permissions, debuggable flag, privilege state + SELinux mode/domain, and collection method. Keep **package/signing**, **process isolation**, **platform/device integrity**, and **server authorization/game rules** separate. State required attacker privilege explicitly (ordinary app, debug build, root user-space, kernel, or server).

### 2. Android static triage (APK / DEX / JNI / frameworks)

Helper scripts and deep guides live under local `scripts/` and `references/android/`:
- **Scripts:** [check-deps.sh](scripts/check-deps.sh), [install-dep.sh](scripts/install-dep.sh), [decompile.sh](scripts/decompile.sh), [find-api-calls.sh](scripts/find-api-calls.sh), [find-firebase-config.sh](scripts/find-firebase-config.sh), [test-firebase-google.sh](scripts/test-firebase-google.sh), [find-fragment-injection.sh](scripts/find-fragment-injection.sh), [setup-frida.sh](scripts/setup-frida.sh), [frida-run.sh](scripts/frida-run.sh), [adb-crash-capture.sh](scripts/adb-crash-capture.sh), and Python static helper [apk_analyzer.py](scripts/apk_analyzer.py).
- **References:** [jadx-usage.md](references/android/jadx-usage.md), [fernflower-usage.md](references/android/fernflower-usage.md), [api-extraction-patterns.md](references/android/api-extraction-patterns.md), [call-flow-analysis.md](references/android/call-flow-analysis.md), [android-fragment-injection.md](references/android/android-fragment-injection.md), [firebase-google-api-testing.md](references/android/firebase-google-api-testing.md), [setup-guide.md](references/android/setup-guide.md), [runtime-and-dfir-notes.md](references/android/runtime-and-dfir-notes.md).

1. **Fingerprint APK** (`AndroidManifest.xml`, `classes*.dex`, `resources.arsc`, `res/`, `lib/<abi>/*.so`, `assets/`, `META-INF/`):
   ```bash
   sha256sum app.apk
   aapt dump badging app.apk | grep -E "^(package|sdkVersion|targetSdkVersion|native-code|application-label)"
   apksigner verify -v app.apk
   apkid app.apk                      # packers/protectors (AppSealing, DexGuard, Tencent ACE, Arxan, Jiagu)
   apktool d -o app_dec app.apk
   jadx -d jadx-out app.apk
   ```
2. **Map managed entry points & anchors:** search `AndroidManifest.xml` for `android.intent.action.MAIN`, `android:exported="true"`, `android:debuggable`, `android:networkSecurityConfig`, deep links, Activities, Services, BroadcastReceivers, and ContentProviders. Run `find-fragment-injection.sh` when exported Activities/fragments appear, and `find-firebase-config.sh` (plus `test-firebase-google.sh` only under authorized active scope) when Firebase URLs/keys surface. Pivot on `SharedPreferences` / `EncryptedSharedPreferences` / `android.security.keystore`, `OkHttpClient` / Retrofit / native Cronet, `javax.crypto` / BouncyCastle, and `System.loadLibrary` + `native` declarations.
3. **Smali rebuild (authorized patching when jadx output won't recompile):** edit `app_dec/smali*/.../*.smali` → `apktool b app_dec -o patched.apk` → `uber-apk-signer -a patched.apk` (zipalign + re-sign) → `adb install -r patched_aligned.apk`.
4. **JNI boundary:** inspect `readelf -s lib/arm64-v8a/<lib>.so | grep -i java` for statically exported `Java_<pkg>_<Class>_<Method>` symbols. For dynamic registration (absent from exports), disassemble `JNI_OnLoad`, follow xrefs to `RegisterNatives`, and decode the `JNINativeMethod` `{name, signature, fnPtr}` table via [reverse-engineering](../reverse-engineering/SKILL.md). For multi-ABI `.rodata` variance, R8 XML/switch resolution, and Android SQLite/cache artifact triage, see [runtime-and-dfir-notes.md](references/android/runtime-and-dfir-notes.md).
5. **Detect & dispatch mobile frameworks:**
   - *Unity IL2CPP / Mono:* locate `libil2cpp.so` (Android) or `UnityFramework` (iOS) + `global-metadata.dat` (or managed DLLs); follow [game-engine](../game-engine/SKILL.md) (pair with `frida-il2cpp-bridge` `Il2Cpp.init()` at runtime).
   - *Unreal:* locate `libUE4.so` / `libUnreal.so`; follow [game-engine](../game-engine/SKILL.md).
   - *Flutter / .NET MAUI / React Native / HarmonyOS:* Dart AOT (`libflutter.so` + `libapp.so` via `blutter`/`reFlutter`), `.NET MAUI` (`libassemblies.<abi>.blob.so` `XABA`/`XALZ`), React Native (`assets/index.android.bundle` / Hermes `.hbc` via `hermes-dec`), HarmonyOS (`.abc` via `arkdecompiler`) — offline Dart/MAUI parsing details in [runtime-and-dfir-notes.md](references/android/runtime-and-dfir-notes.md).

### 3. Dynamic instrumentation, root, kernel, and mobile surfaces

- **Frida modes** — `injected` (`frida-server` on rooted device/emulator in `/data/local/tmp`), `embedded` (`frida-gadget` repackaged via `objection patchapk -s app.apk`), and `preloaded` — are **integration modes, not stealth levels or early-execution guarantees**. Record exact Frida revision, entry point, privilege, and missed startup windows. Quick Java hook pattern (for native `Interceptor.attach` / `Memory.scan` patterns, see [reverse-engineering](../reverse-engineering/SKILL.md); companion MCP: `frida-mcp` in [MCP-CATALOG.md](../../MCP-CATALOG.md)):
  ```javascript
  Java.perform(() => {
    const Target = Java.use('com.example.Target');
    Target.check.implementation = function (...args) {
      const ret = this.check(...args);
      console.log(`check(${args}) => ${ret}`);
      return ret;
    };
  });
  ```
- **Other runtime tools:** `objection -g <pkg> explore` (`android hooking list classes`, `android hooking watch class ...`); LSPosed/Xposed; native hook libs (**Substrate**, **And64InlineHook**, **xHook** PLT, **Dobby**); memory access via GameGuardian, `ceserver` + Cheat Engine, or `/proc/<pid>/mem` (`pread64`/`pwrite64`). Android native overlay rendering binds `ANativeWindow_fromSurface(env, surface)` with GLES/Vulkan (often paired with Zygisk + ImGui).
- **Zygisk lifecycle hooks:** subclass `zygisk::ModuleBase` implementing `onLoad`, `preAppSpecialize`, and `postAppSpecialize`.
- **Root frameworks & SELinux:** **Magisk** (systemless boot-image patch, DenyList; MagiskHide deprecated), **KernelSU** (kernel component granting user-space root), **APatch** (KernelPatch + kernel modules). A root-enabled app does **not** run all code in kernel mode — distinguish user-space creds, privileged services, kernel modules, and interfaces. Android **SELinux** constrains even root processes; inspect enforcement state, domain, and denials (for modified kernels, state collector trust assumptions explicitly).
- **Android kernel & eBPF:** legacy LKM vs GKI `vendor_dlkm` modules (built from ACK/GKI/OEM BSP with Bazel or `build/build.sh` + Device Trees; common interfaces: custom mem device, syscall/Binder hooks, GPU buffer inspect). eBPF tracing/debugging tools (**stackplz**, **eDBG**, **tracee**) attach to tracepoints/kprobes/uprobes without LKMs when GKI BPF features, BTF, privileges, SELinux, and lockdown allow — CO-RE is not run-everywhere, and BPF programs/maps/links/loaders still produce observable surface.
- **High-value Android CVE research surfaces** (check monthly Android Security Bulletins): *app-level* — WebView JS-bridge/RCE chains, intent redirection, deep-link abuse, exported ContentProvider leaks, Parcel/Bundle serialization bugs; *kernel-level* — Binder UAF, ion/DMA-BUF priv-esc, GPU drivers (Adreno, Mali, PowerVR), SELinux bypass chains. (Common mobile anti-cheat systems: Tencent ACE, NetEase Protection, custom — checking root/JB, Frida port `27042`/`/proc/self/maps`/`gum-js-loop`/`linjector`, emulator `Build.FINGERPRINT`/sensors/FS/timing, `Debug.isDebuggerConnected()`/`ro.debuggable`/`TracerPid`, signature/code integrity.)

### 4. iOS analysis workflow (parallel)

Unpack IPA (zip → `Payload/<App>.app/`). Decrypt FairPlay-encrypted App Store binaries only on authorized jailbroken test devices (`frida-ios-dump`, `bagbak`, `Clutch`/`dumpdecrypted`). Inspect Mach-O via IDA/Ghidra/Hopper and dump Objective-C headers with `class-dump`. Dynamic tools on jailbroken devices: Frida, Logos/Theos (`%hook Cls` / `%orig` / `%end`), Cycript, Flex, H5GG, `ceserver-ios`. Non-jailbroken authorized installs use developer/enterprise signing or AltStore sideloading.

### 5. Verify attestation, root-indicator, and TLS/NSC contracts

- **Play Integrity API** (replaces deprecated SafetyNet): validate request details, package/caller identity, **nonce binding, and freshness** *server-side* before reading `appIntegrity`, `deviceIntegrity`, and `accountDetails`. Hardware-backed Keystore: verify certificate chain to Google attestation CA and `KeyInfo.isInsideSecureHardware()` (TEE/StrongBox).
- **Apple App Attest / DeviceCheck:** validate attestation + assertion chains, **challenge, and monotonic counter** server-side; keep development vs production environments separate.
- **Root-indicator & detector discipline:** record collection method, observer privilege, and source trust for filesystem/package/prop/runtime checks. Developer builds, custom ROMs, stock emulators, OS updates, stale artifacts, or missing visibility explain indicators *and* their absence. Missing telemetry or one passed local check ≠ unmodified device or stealth proof; a root indicator ≠ cheating; a valid attestation verdict ≠ validated game logic.
- **Network Security Config (NSC) & TLS observation:** inspect the actual networking stack (Java/OkHttp vs custom native BoringSSL/Cronet/Flutter), `targetSdkVersion` (controls default CA trust), manifest-linked `NetworkSecurityConfig`, domain policy, and build variant. Debug-only trust anchors apply only when `android:debuggable="true"` — **a successful debug proxy capture cannot establish release-build TLS trust or pinning**. Replacement Java `TrustManager` hooks do not generalize to custom native TLS stacks. Inspect authorized debug builds or existing captures without weakening release trust configuration.

## Examples

- **Input:** "Mitmproxy intercepts HTTPS traffic on our `debuggable` Android staging APK using a user CA, so release certificate pinning is broken."
  **Output:** Unverified — debug capture does not establish release-build trust. Inspect the packaged release APK's `AndroidManifest.xml` (`android:debuggable="false"`), linked `network_security_config.xml` (`<debug-overrides>` vs `<domain-config>` `<pin-set>`), `targetSdkVersion`, and actual HTTP stack (OkHttp vs native Cronet/BoringSSL) before reporting a pinning defect.
- **Input:** "Android game APK has no `Java_*` exports matching `native boolean verifyToken(String)` in `libcore.so`."
  **Output:** Run `readelf -s` to confirm absence of static JNI mangling, then locate `JNI_OnLoad` in IDA/Ghidra (via [reverse-engineering](../reverse-engineering/SKILL.md)), xref `(*env)->RegisterNatives`, parse the `JNINativeMethod` array (name, JNI descriptor `(Ljava/lang/String;)Z`, function pointer), and inspect or attach a Frida `Interceptor` to the resolved address on an authorized test device.

## Constraints

- Operate **only** on applications, APKs/IPAs, and devices you own or have explicit authorization to test; if scope is unclear, ask.
- Do not weaken production TLS/pinning configs when reviewing authorized debug builds, and do not publish operational pinning/integrity bypass recipes against unauthorized third-party apps.
- Do not assume root privileges mean kernel execution, ignore SELinux confinement, rank Magisk/KernelSU/APatch or Frida modes on a fixed stealth tier, or assume eBPF CO-RE works on every GKI kernel.
- Keep local root observations, remote attestation verdicts, backend authorization, and misconduct enforcement separate; verify IAPs and entitlements server-side via [game-server-security](../game-server-security/SKILL.md).
