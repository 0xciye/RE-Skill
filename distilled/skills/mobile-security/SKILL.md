---
name: mobile-security
description: "Analyze Android (APK/AAB/DEX/smali, JNI, Flutter, Hermes, Zygisk, Magisk/KernelSU/APatch, SELinux, GKI/eBPF), iOS (IPA, ObjC/Logos, sideloading), and HarmonyOS (.abc) packages, Frida instrumentation, Play Integrity/App Attest verification, and mobile Network Security Config. Route shared Unity/Unreal object models to game-engine and deep native .so reversing to reverse-engineering."
---

# Mobile Application and Game Security

## When to use
- Unpacking/fingerprinting/decompiling/smali-patching APKs/AABs (`apktool`, `jadx`, `apksigner`, `APKiD`); auditing manifests, exported components, intents, WebViews, Firebase configs, JNI bridges.
- Identifying mobile runtimes (Flutter/Dart snapshots, React Native/Hermes bytecode, HarmonyOS `.abc`) or Unity/Unreal mobile binaries (`libil2cpp.so`, `UnityFramework`, `libUE4.so`).
- Frida hooks (Java/native/objection), Zygisk modules, native hook libs (`And64InlineHook`, `xHook`, `Dobby`, `Substrate`), Android kernel/GKI `vendor_dlkm` and eBPF (`stackplz`, `eDBG`, `tracee`).
- iOS IPAs (Mach-O, decryption, `class-dump`, Logos/Theos, sideloading, H5GG).
- Root/jailbreak frameworks (Magisk, KernelSU, APatch), SELinux, Play Integrity, Hardware Keystore/StrongBox, Apple App Attest, Android `NetworkSecurityConfig`/TLS trust.
- **Route elsewhere:** Unity IL2CPP/Mono & Unreal object models / SDK dumping → [game-engine](../game-engine/SKILL.md); deep ARM64/ELF `.so` or Mach-O disasm + input-to-sink → [reverse-engineering](../reverse-engineering/SKILL.md); IAP receipts/entitlement authz/replays → [game-server-security](../game-server-security/SKILL.md); CI/release provenance → [game-supply-chain-security](../game-supply-chain-security/SKILL.md); malware triage/YARA/IoCs → [malware-analysis](../malware-analysis/SKILL.md); disputed attestation/stealth → [research-rigor](../research-rigor/SKILL.md).

## 1. Record baseline & trust layers
Log: device model/emulator (LDPlayer, BlueStacks, NoxPlayer, MEmu, AVD, Waydroid), OS build, ABI (`arm64-v8a`, `armeabi-v7a`, `x86_64`), package SHA-256, signer cert + APK Signature Scheme (`v1` JAR `META-INF/`, `v2` whole-APK, `v3` key rotation, `v4` incremental), entitlements/permissions, debuggable flag, privilege state + SELinux mode/domain, collection method. Keep **package/signing** · **process isolation** · **platform/device integrity** · **server authz/game rules** separate. State required attacker privilege explicitly (ordinary app, debug build, root user-space, kernel, server).

## 2. Android static triage (APK/DEX/JNI/frameworks)
Scripts under `scripts/`, deep guides under `references/android/`:
- **Scripts:** [check-deps.sh](scripts/check-deps.sh), [install-dep.sh](scripts/install-dep.sh), [decompile.sh](scripts/decompile.sh), [find-api-calls.sh](scripts/find-api-calls.sh), [find-firebase-config.sh](scripts/find-firebase-config.sh), [test-firebase-google.sh](scripts/test-firebase-google.sh), [find-fragment-injection.sh](scripts/find-fragment-injection.sh), [setup-frida.sh](scripts/setup-frida.sh), [frida-run.sh](scripts/frida-run.sh), [adb-crash-capture.sh](scripts/adb-crash-capture.sh), [apk_analyzer.py](scripts/apk_analyzer.py).
- **References:** [jadx-usage.md](references/android/jadx-usage.md), [fernflower-usage.md](references/android/fernflower-usage.md), [api-extraction-patterns.md](references/android/api-extraction-patterns.md), [call-flow-analysis.md](references/android/call-flow-analysis.md), [android-fragment-injection.md](references/android/android-fragment-injection.md), [firebase-google-api-testing.md](references/android/firebase-google-api-testing.md), [setup-guide.md](references/android/setup-guide.md), [runtime-and-dfir-notes.md](references/android/runtime-and-dfir-notes.md).

1. **Fingerprint** (`AndroidManifest.xml`, `classes*.dex`, `resources.arsc`, `res/`, `lib/<abi>/*.so`, `assets/`, `META-INF/`):
   ```bash
   sha256sum app.apk
   aapt dump badging app.apk | grep -E "^(package|sdkVersion|targetSdkVersion|native-code|application-label)"
   apksigner verify -v app.apk
   apkid app.apk                      # packers (AppSealing, DexGuard, Tencent ACE, Arxan, Jiagu)
   apktool d -o app_dec app.apk
   jadx -d jadx-out app.apk
   ```
2. **Map entry points/anchors:** `AndroidManifest.xml` for `android.intent.action.MAIN`, `android:exported="true"`, `android:debuggable`, `android:networkSecurityConfig`, deep links, Activities/Services/Receivers/Providers. Run `find-fragment-injection.sh` for exported Activities/fragments, `find-firebase-config.sh` (+ `test-firebase-google.sh` only under authorized active scope) for Firebase URLs/keys. Pivot on `SharedPreferences`/`EncryptedSharedPreferences`/`android.security.keystore`, `OkHttpClient`/Retrofit/native Cronet, `javax.crypto`/BouncyCastle, `System.loadLibrary` + `native` decls.
3. **Smali rebuild (authorized, when jadx won't recompile):** edit `app_dec/smali*/.../*.smali` → `apktool b app_dec -o patched.apk` → `uber-apk-signer -a patched.apk` → `adb install -r patched_aligned.apk`.
4. **JNI boundary:** `readelf -s lib/arm64-v8a/<lib>.so | grep -i java` for static `Java_<pkg>_<Class>_<Method>`. For dynamic registration (absent from exports), disassemble `JNI_OnLoad`, xref `RegisterNatives`, decode `JNINativeMethod` `{name, signature, fnPtr}` via [reverse-engineering](../reverse-engineering/SKILL.md). Multi-ABI `.rodata`, R8 XML/switch resolution, SQLite/cache triage → [runtime-and-dfir-notes.md](references/android/runtime-and-dfir-notes.md).
   - **Packed/shelled APK** (`apkid` flags: 360 `libjiagu.so`/`com.stub.StubApp`, Tencent Legu `libshell*.so`/`com.tencent.StubShell`, Bangcle `libDexHelper.so`/`com.secneo.apkwrapper`): jadx sees only the loader stub → recover the runtime DEX via BlackDex (no-root), FART (ART dump), or a Frida hook at `DexFile::OpenMemory` / enumerate `loader.getDexFileList()`, then decompile the dump.
5. **Detect & dispatch frameworks:**
   - *Unity IL2CPP/Mono:* `libil2cpp.so` (Android) / `UnityFramework` (iOS) + `global-metadata.dat` (or managed DLLs) → [game-engine](../game-engine/SKILL.md) (pair `frida-il2cpp-bridge` `Il2Cpp.init()` at runtime).
   - *Unreal:* `libUE4.so`/`libUnreal.so` → [game-engine](../game-engine/SKILL.md).
   - *Flutter/.NET MAUI/React Native/HarmonyOS:* Dart AOT (`libflutter.so` + `libapp.so` via `blutter`/`reFlutter`), MAUI (`libassemblies.<abi>.blob.so` `XABA`/`XALZ`), RN (`assets/index.android.bundle` / Hermes `.hbc` via `hermes-dec`), HarmonyOS (`.abc` via `arkdecompiler`) — offline Dart/MAUI details in [runtime-and-dfir-notes.md](references/android/runtime-and-dfir-notes.md).

## 3. Dynamic instrumentation, root, kernel, mobile surfaces
- **Frida modes** — `injected` (`frida-server` on rooted device/emulator in `/data/local/tmp`), `embedded` (`frida-gadget` via `objection patchapk -s app.apk`), `preloaded` — are **integration modes, not stealth levels or early-exec guarantees**. Record Frida revision, entry point, privilege, missed startup windows. Java hook pattern (native `Interceptor.attach`/`Memory.scan` → [reverse-engineering](../reverse-engineering/SKILL.md); MCP `frida-mcp` in [MCP-CATALOG.md](../../MCP-CATALOG.md)):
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
- **Other runtime tools:** `objection -g <pkg> explore` (`android hooking list classes`, `watch class`); LSPosed/Xposed; native hook libs (Substrate, And64InlineHook, xHook PLT, Dobby); memory via GameGuardian, `ceserver` + Cheat Engine, `/proc/<pid>/mem` (`pread64`/`pwrite64`). Native overlay binds `ANativeWindow_fromSurface(env, surface)` with GLES/Vulkan (often Zygisk + ImGui).
- **Zygisk lifecycle:** subclass `zygisk::ModuleBase` implementing `onLoad`, `preAppSpecialize`, `postAppSpecialize`.
- **Root frameworks & SELinux:** Magisk (systemless boot-image patch, DenyList; MagiskHide deprecated), KernelSU (kernel component granting user-space root), APatch (KernelPatch + kernel modules). A root app does **not** run all code in kernel mode — distinguish user-space creds, privileged services, kernel modules, interfaces. SELinux constrains even root; inspect enforcement state, domain, denials (for modified kernels, state collector trust assumptions).
- **Android kernel & eBPF:** legacy LKM vs GKI `vendor_dlkm` (ACK/GKI/OEM BSP, Bazel or `build/build.sh` + DTs; interfaces: custom mem device, syscall/Binder hooks, GPU buffer inspect). eBPF (stackplz, eDBG, tracee) attach to tracepoints/kprobes/uprobes without LKMs when GKI BPF/BTF/privileges/SELinux/lockdown allow — CO-RE isn't run-everywhere; programs/maps/links/loaders produce observable surface.
- **High-value Android CVE surfaces** (monthly Android Security Bulletins): *app-level* — WebView JS-bridge/RCE, intent redirection, deep-link abuse, exported ContentProvider leaks, Parcel/Bundle serialization; *kernel* — Binder UAF, ion/DMA-BUF priv-esc, GPU drivers (Adreno, Mali, PowerVR), SELinux bypass. (Mobile AC: Tencent ACE, NetEase Protection, custom — root/JB checks, Frida port `27042`/`/proc/self/maps`/`gum-js-loop`/`linjector`, emulator `Build.FINGERPRINT`/sensors/FS/timing, `Debug.isDebuggerConnected()`/`ro.debuggable`/`TracerPid`, signature/code integrity.)

## 4. iOS workflow (parallel)
Unpack IPA (zip → `Payload/<App>.app/`). Decrypt FairPlay App Store binaries only on authorized jailbroken devices (`frida-ios-dump`, `bagbak`, `Clutch`/`dumpdecrypted`). Inspect Mach-O via IDA/Ghidra/Hopper; dump ObjC headers with `class-dump`. Dynamic (jailbroken): Frida, Logos/Theos (`%hook Cls`/`%orig`/`%end`), Cycript, Flex, H5GG, `ceserver-ios`. Non-jailbroken authorized: developer/enterprise signing or AltStore sideloading. Common native checks to locate during authorized analysis: jailbreak/signature `MISValidateSignature`, anti-debug `ptrace(PT_DENY_ATTACH=31)` + `sysctl(CTL_KERN,KERN_PROC,KERN_PROC_PID)` P_TRACED, injection `_dyld_get_image_count`, TLS trust `SecTrustEvaluate`; recover crypto keys by instrumenting `CCCrypt` in `libcommonCrypto.dylib`.

## 5. Verify attestation, root-indicator, TLS/NSC contracts
- **Play Integrity API** (replaces SafetyNet): validate request details, package/caller identity, **nonce binding + freshness** *server-side* before reading `appIntegrity`/`deviceIntegrity`/`accountDetails`. Hardware Keystore: verify chain to Google attestation CA + `KeyInfo.isInsideSecureHardware()` (TEE/StrongBox).
- **Apple App Attest/DeviceCheck:** validate attestation + assertion chains, **challenge + monotonic counter** server-side; keep dev vs prod separate.
- **Root-indicator discipline:** record collection method, observer privilege, source trust for filesystem/package/prop/runtime checks. Dev builds, custom ROMs, emulators, OS updates, stale artifacts, missing visibility explain indicators *and* their absence. Missing telemetry or one passed local check ≠ unmodified device/stealth; a root indicator ≠ cheating; a valid attestation verdict ≠ validated game logic.
- **Network Security Config & TLS:** inspect actual networking stack (Java/OkHttp vs native BoringSSL/Cronet/Flutter), `targetSdkVersion` (controls default CA trust), manifest-linked `NetworkSecurityConfig`, domain policy, build variant. Debug-only trust anchors apply only when `android:debuggable="true"` — **a debug proxy capture cannot establish release-build TLS trust or pinning**. Replacement Java `TrustManager` hooks don't generalize to native TLS stacks. Inspect authorized debug builds or existing captures without weakening release trust.

## Constraints
- Operate **only** on apps/APKs/IPAs/devices you own or are authorized to test; if scope is unclear, ask.
- Don't weaken production TLS/pinning when reviewing authorized debug builds, and don't publish operational pinning/integrity bypass recipes against unauthorized third-party apps.
- Don't assume root = kernel execution, ignore SELinux, rank Magisk/KernelSU/APatch or Frida modes on a fixed stealth tier, or assume eBPF CO-RE works on every GKI kernel.
- Keep local root observations, remote attestation verdicts, backend authz, and enforcement separate; verify IAPs/entitlements server-side via [game-server-security](../game-server-security/SKILL.md).
