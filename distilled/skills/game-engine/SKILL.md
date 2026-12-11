---
name: game-engine
description: "Inspect game-engine architecture, trust boundaries, object models, and SDK/metadata extraction for Unreal (Dumper-7/UE4SS), Unity (IL2CPP/Mono), Source/Source 2 (NetVars/CreateInterface), Godot (GDExtension), and custom engines. Do not use for graphics hooking or server-side replication authority."
---

# Game Engine Internals and SDK Extraction

## When to use
- Fingerprinting an engine, scripting runtime (IL2CPP vs Mono, Blueprints, GDScript, Lua), stripping level, or plugin/extension contract.
- Extracting SDK headers, class metadata, symbols, or NetVars/schemas for Unreal/Unity/Source on authorized desktop/mobile builds.
- Mapping engine-level trust boundaries across reflected metadata, native/managed execution, serialized assets, editor/runtime plugins, source-licensing tiers.
- Identifying game-editor MCP servers (Unreal, Unity, Godot) for authorized prototyping/scene control.
- **Route elsewhere:** rendering hooks/overlays/shaders/capture/W2S → [graphics-api](../graphics-api/SKILL.md); native disasm & obfuscation → [reverse-engineering](../reverse-engineering/SKILL.md); APK/IPA unpacking + Frida → [mobile-security](../mobile-security/SKILL.md); cheat taxonomy → [game-hacking](../game-hacking/SKILL.md); server authority/prediction/clocks/replay → [game-server-security](../game-server-security/SKILL.md); build/update/mod distribution → [game-supply-chain-security](../game-supply-chain-security/SKILL.md); owned-build sanitizer crashes in importers → [research-rigor](../research-rigor/SKILL.md).

## 1. Baseline engine build & trust boundaries
1. Record: engine family & exact branch/version, game build/SHA-256, platform/ABI, scripting backend, metadata/code stripping, symbol availability, loaded plugin/extension versions.
2. Separate five engine surfaces (describe any threat by the failing boundary):
   - **Reflected metadata** (incomplete view of native memory)
   - **Native/managed execution** (JIT, AOT/IL2CPP, script VM)
   - **Serialized assets & importers** (untrusted parsing boundary)
   - **Plugins/extensions** (in-process code exec; verify versioned compatibility manifests — e.g. Godot 4.4 `GDExtension` specifies engine version + platform/build/arch)
   - **Editor vs shipped runtime** (never assume editor tooling/symbols/debug paths exist in release; replication authority → [game-server-security](../game-server-security/SKILL.md))
3. Respect licensing: open-source (Godot, Bevy, Fyrox, Cocos2d-x), source-available/custom (Unreal via Epic account, CRYENGINE, Valve Source SDK 2013 non-commercial), reference-source subsets (Unity C# reference). Repository visibility ≠ unrestricted reuse.

## 2. Engine-specific object model & extraction

### Unreal Engine (UE4/UE5)
- **Markers:** `UnrealEngine` version strings, `.pak`/`.utoc`/`.ucas`; mobile `libUE4.so`/`libUnreal.so`; UE5 double-precision world vectors (`LWC`).
- **Core hierarchy:** `UObject → UField → UStruct → UClass`; `UObject → AActor → APawn → ACharacter → APlayerCharacter`.
- **Key globals (build-specific):** `GUObjectArray`/`GObjects` (filter by lifecycle/flags/reachability), `GNames`/`FNamePool` (format varies by version), `GWorld` (`UWorld*`), `GEngine` (`UEngine*`).
- **Common fields:** `UObject` typically holds VTable, flags, internal index, class, name, outer pointer — exact order/packing/presence build-specific. Containers: `FName`, `TArray`, `TMap`. Blueprint bytecode in `UFunction::Script`.
- **Extraction:** identify UE version from binary signatures → run version-matched `Dumper-7` (or `UnrealDumper`, or `UE4SS` for live scripting + dump) against an authorized process → emit C++ SDK headers (`UObject`, `UClass`, `UFunction`, `FProperty`/`UProperty`).
- **Boundary limit:** reflection covers annotated (`UPROPERTY`/`UFUNCTION`) members only — native-only fields and C++ lifetime need disasm via [reverse-engineering](../reverse-engineering/SKILL.md).

### Unity — IL2CPP and Mono
- **Mono markers:** `mono.dll`/`mono-2.0-bdwgc.dll`, `*_Data/Managed/Assembly-CSharp.dll`. *Workflow:* decompile `Assembly-CSharp.dll` + siblings with ILSpy (`ilspycmd`/external ILSpy MCP in [MCP-CATALOG.md](../../MCP-CATALOG.md)) or dnSpyEx; attach Cheat Engine Mono helper for runtime.
- **IL2CPP markers:** `GameAssembly.dll` (Win), `libil2cpp.so` (Android), `UnityFramework` (iOS) + `global-metadata.dat` (string pool, type defs, method sigs).
  - *Core chain:* `Il2CppDomain → Il2CppAssembly → Il2CppImage → Il2CppClass` (fields, methods, vtable, `static_fields`). Native exports: `il2cpp_domain_get()`, `il2cpp_class_from_name()`, `il2cpp_assembly_get_image()`, `il2cpp_resolve_icall()`, `il2cpp_runtime_invoke()`.
  - *Workflow:* locate binary + `global-metadata.dat` (if encrypted metadata, recover decrypted blob via [reverse-engineering](../reverse-engineering/SKILL.md) first) → run `Il2CppDumper` (or `Cpp2IL`) → import `il2cpp.h` + `script.json` into IDA/Ghidra; inspect `dump.cs` for type/method RVA map. Headless fallback (IL2CPP v29 + Unity SerializedFile v22): locate `Il2CppCodeGenModule` via pointer xref to `"Assembly-CSharp.dll\0"` to map `0x06xxxxxx` method tokens (`global-metadata.dat` `typeDefinitions` header offset `hdr[38]`, stride `88`, token `mv[5]`) to native RVAs, decode string-literal tokens (`(q >> 29) == 5`, `(q & 1) == 1`, `idx = (q & 0x1FFFFFFF) >> 1` bounds-checked vs `stringLiteralSize // 8`), parse SerializedFile v22 (`msz, fsz = >IQ @ 20`, `doff = >Q @ 32`, `off = 48`; `cid=1/4/224/212/114/213/28`) recursively scaling child `Transform`/`RectTransform` coords (`wx = px + lx * psx`). Dynamic runs: Frida + `frida-il2cpp-bridge` (`Il2Cpp.init()`).
  - *Boundary limit:* managed assemblies go stripping → C++ codegen → native compile; reconstructed metadata ≠ unstripped coverage or exact original C#.

### Source / Source 2
- **Source 1:** resolve interfaces via exported `CreateInterface` factory (`CHLClient`, `IVEngineClient`, `IClientEntityList → GetClientEntity(i)`, `IEngineTrace`, `ICvar → FindVar(...)`, `ISurface`, `IPanel`). Extract NetVars by walking the `ClientClass` list from `CHLClient`, traversing each `RecvTable → RecvProp` recursively to map `Class → Prop → offset` (e.g. `hazedumper`).
- **Source 2:** don't hardcode legacy flat layouts/schemas — inspect `client.dll` schema system defs, regenerate per build with `source2gen` (or `cs2-dumper`).

### Godot & custom engines
- **Godot:** `.pck` archive, GDScript bytecode or C# assemblies, native extensions in `.gdextension` manifest.
- **Custom native** (CRYENGINE, Cocos2d-x, Bevy, Fyrox, proprietary): inspect strings/RTTI, archive headers, physics/math libs (PhysX, Bullet, GLM, DirectXMath), networking (KCP, Steam Networking); fall back to [reverse-engineering](../reverse-engineering/SKILL.md) pattern scans + struct recovery.

## 3. Editor MCPs (owned project automation only)
For controlling an engine editor (spawning actors, inspecting blueprints/scenes, scripting) — distinct from binary RE MCPs in [MCP-CATALOG.md](../../MCP-CATALOG.md) — pair with the engine's editor MCP: Unreal Engine MCP, Unity MCP, or Godot MCP.

## 4. Report
Deliver: engine/build/ABI baseline, scripting backend, extraction tool + version, affected trust boundary, recovered symbols/offsets (noting stripped/native-only/encrypted gaps), version-validity caveat.

## Constraints
- Operate **only** on authorized builds, owned projects, or licensed SDKs; if scope/license is unclear, ask.
- Don't hardcode/reuse `UObject` member order, `GObjects`/`GWorld` RVAs, IL2CPP RVAs, or Source NetVar offsets across builds; record build ID + regeneration tool with every offset dump.
- Don't treat engine identification, schema extraction, or object-list visibility as proof of a vulnerability or server compromise.
- Don't assume Unity IL2CPP output equals original C# or that Unreal reflection covers native-only fields.
