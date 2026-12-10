---
name: game-engine
description: "Inspect game-engine architecture, trust boundaries, object models, and SDK/metadata extraction for Unreal (Dumper-7/UE4SS), Unity (IL2CPP/Mono), Source/Source 2 (NetVars/CreateInterface), Godot (GDExtension), and custom engines. Do not use for graphics hooking or server-side replication authority."
---

# Game Engine Internals and SDK Extraction

## Goal

Identify a target game's exact engine branch, scripting backend, trust boundaries, and object model, and extract version-accurate metadata or SDK headers without generalizing build-specific layouts.

## When to use

- Fingerprinting an engine, scripting runtime (IL2CPP vs Mono, Blueprints, GDScript, Lua), stripping level, or plugin/extension contract.
- Extracting SDK headers, class metadata, symbols, or NetVars/schemas for Unreal, Unity, or Source/Source 2 on authorized desktop or mobile builds.
- Mapping engine-level trust boundaries across reflected metadata, native/managed execution, serialized assets, editor/runtime plugins, and source-licensing tiers.
- Identifying game-editor MCP servers (Unreal, Unity, Godot) for authorized prototyping/scene control.
- **Route elsewhere:** rendering API hooks, overlays, shaders, capture, and W2S → [graphics-api](../graphics-api/SKILL.md); native binary disassembly and obfuscation → [reverse-engineering](../reverse-engineering/SKILL.md); APK/IPA unpacking and Frida setup → [mobile-security](../mobile-security/SKILL.md); cheat threat taxonomy → [game-hacking](../game-hacking/SKILL.md); server authority, prediction, clocks, and replay fidelity → [game-server-security](../game-server-security/SKILL.md); build/update/mod distribution trust → [game-supply-chain-security](../game-supply-chain-security/SKILL.md); owned-build sanitizer crashes in importers → [research-rigor](../research-rigor/SKILL.md).

## Instructions

### 1. Baseline the engine build and trust boundaries

1. Record: engine family & exact branch/version, game build/SHA-256, platform/ABI, scripting backend, metadata/code stripping settings, symbol availability, and loaded plugin/extension versions.
2. Separate the five engine surfaces (describe any threat by the specific failing boundary):
   - **Reflected metadata** (incomplete view of native memory)
   - **Native / managed execution** (JIT, AOT/IL2CPP, script VM)
   - **Serialized assets & importers** (untrusted parsing boundary)
   - **Plugins / extensions** (in-process code execution; verify versioned compatibility manifests — e.g. Godot 4.4 `GDExtension` specifies engine version + platform/build/arch)
   - **Editor vs shipped runtime** (never assume editor tooling, symbols, or debug paths exist in release builds; replication authority belongs to [game-server-security](../game-server-security/SKILL.md))
3. Respect licensing distinctions when inspecting engine code: open-source (Godot, Bevy, Fyrox, Cocos2d-x), source-available / custom-licensed (Unreal via Epic account, CRYENGINE, Valve Source SDK 2013 non-commercial license), and reference-source subsets (Unity C# reference). Repository visibility ≠ unrestricted reuse.

### 2. Follow the engine-specific object model and extraction workflow

#### Unreal Engine (UE4 / UE5)
- **Markers:** `UnrealEngine` version strings, `.pak`/`.utoc`/`.ucas` containers; mobile `libUE4.so` / `libUnreal.so`; UE5 uses double-precision world vectors (`LWC`).
- **Core hierarchy:** `UObject → UField → UStruct → UClass` and `UObject → AActor → APawn → ACharacter → APlayerCharacter`.
- **Key globals (build-specific):** `GUObjectArray` / `GObjects` (registered object slots — always filter by lifecycle/flags/reachability), `GNames` / `FNamePool` (string storage; format varies by version), `GWorld` (`UWorld*`), `GEngine` (`UEngine*`).
- **Common fields:** `UObject` typically holds VTable, flags, internal index, class, name, and outer pointer — exact order, packing, and presence are build-specific. Common containers: `FName`, `TArray`, `TMap`. Blueprint bytecode lives in `UFunction::Script`.
- **Extraction steps:** identify UE version from binary signatures → run version-matched `Dumper-7` (or `UnrealDumper`, or `UE4SS` when live scripting + dump is needed) against an authorized process → emit C++ SDK headers (`UObject`, `UClass`, `UFunction`, `FProperty`/`UProperty`).
- **Boundary limit:** Unreal reflection covers annotated (`UPROPERTY`/`UFUNCTION`) members only — native-only fields and C++ object lifetime require disassembly under [reverse-engineering](../reverse-engineering/SKILL.md).

#### Unity — IL2CPP and Mono
- **Mono markers:** `mono.dll` / `mono-2.0-bdwgc.dll`, `*_Data/Managed/Assembly-CSharp.dll`.
  - *Workflow:* directly decompile `Assembly-CSharp.dll` (and sibling managed assemblies) using ILSpy (`ilspycmd` or the external ILSpy MCP listed in [MCP-CATALOG.md](../../MCP-CATALOG.md)) or dnSpyEx; attach Cheat Engine's Mono helper for runtime inspection if needed.
- **IL2CPP markers:** `GameAssembly.dll` (Windows), `libil2cpp.so` (Android), or `UnityFramework` (iOS) paired with `global-metadata.dat` (string pool, type defs, method sigs).
  - *Core chain:* `Il2CppDomain → Il2CppAssembly → Il2CppImage → Il2CppClass` (fields, methods, vtable, `static_fields`). Key native exports: `il2cpp_domain_get()`, `il2cpp_class_from_name()`, `il2cpp_assembly_get_image()`, `il2cpp_resolve_icall()`, `il2cpp_runtime_invoke()`.
  - *Workflow:* locate binary + `global-metadata.dat` (if protected/encrypted metadata, recover decrypted blob via [reverse-engineering](../reverse-engineering/SKILL.md) first) → run `Il2CppDumper` (or `Cpp2IL`) → import `il2cpp.h` and `script.json` into IDA/Ghidra; inspect `dump.cs` for C# type/method RVA map. Headless fallback without dumpers/AssetStudio (IL2CPP v29 + Unity SerializedFile v22): locate `Il2CppCodeGenModule` via pointer xref to `"Assembly-CSharp.dll\0"` to map `0x06xxxxxx` method tokens (`global-metadata.dat` `typeDefinitions` header offset `hdr[38]`, stride `88`, token `mv[5]`) to native RVAs, decode string-literal tokens (`(q >> 29) == 5`, `(q & 1) == 1`, `idx = (q & 0x1FFFFFFF) >> 1` bounds-checked against `stringLiteralSize // 8`), and parse SerializedFile v22 (`msz, fsz = >IQ @ 20`, `doff = >Q @ 32`, `off = 48`; `cid=1/4/224/212/114/213/28`) recursively scaling child `Transform`/`RectTransform` coordinates (`wx = px + lx * psx`, covering both inactive siblings and nested grandchildren). On mobile/desktop dynamic runs, Frida works with `frida-il2cpp-bridge` (`Il2Cpp.init()`).
  - *Boundary limit:* managed assemblies go through stripping → C++ codegen → native compile; reconstructed metadata does not guarantee unstripped coverage or exact original C# source.

#### Source / Source 2
- **Source 1:** resolve interfaces via the exported `CreateInterface` factory (`CHLClient`, `IVEngineClient`, `IClientEntityList → GetClientEntity(i)`, `IEngineTrace`, `ICvar → FindVar(...)`, `ISurface`, `IPanel`). Extract NetVars by walking the `ClientClass` linked list from `CHLClient`, traversing each `RecvTable → RecvProp` recursively to map `Class → Prop → offset` (e.g. via `hazedumper`).
- **Source 2:** do not hardcode legacy flat layouts or schemas — inspect `client.dll` schema system definitions and regenerate per build with `source2gen` (or `cs2-dumper` where applicable).

#### Godot & custom engines
- **Godot:** `.pck` archive, GDScript bytecode or C# assemblies, native extensions declared in `.gdextension` manifest.
- **Other / custom native engines** (CRYENGINE, Cocos2d-x, Bevy, Fyrox, proprietary): inspect strings/RTTI, archive headers, physics/math libs (PhysX, Bullet, GLM, DirectXMath), and networking stacks (KCP, Steam Networking); fall back to [reverse-engineering](../reverse-engineering/SKILL.md) pattern scans and struct recovery.

### 3. Select editor MCPs (only for owned project automation)

For controlling an engine editor (spawning actors, inspecting blueprints/scenes, scripting) — distinct from binary RE MCPs in [MCP-CATALOG.md](../../MCP-CATALOG.md) — pair with the engine's editor MCP: Unreal Engine MCP, Unity MCP, or Godot MCP.

### 4. Report findings cleanly

Deliver: engine/build/ABI baseline, scripting backend, extraction tool + version, affected trust boundary, recovered symbols/offsets (noting stripped/native-only/encrypted gaps), and version-validity caveat.

## Examples

- **Input:** "A Windows Unity build ships `GameAssembly.dll` and `Data/il2cpp_data/Metadata/global-metadata.dat` (header starts with unknown bytes instead of `AF 1B B1 FA`). Recover class method RVAs."
  **Output:** Records IL2CPP backend (not Mono, so no `Assembly-CSharp.dll`). Flags non-standard `global-metadata.dat` header magic (`0xFAB11BAF` expected LE), defers metadata loader decryption/dumping to [reverse-engineering](../reverse-engineering/SKILL.md), then instructs running `Il2CppDumper` on the recovered metadata + `GameAssembly.dll` and loading `il2cpp.h` + `script.json` into IDA/Ghidra while noting stripped-member limits.
- **Input:** "Dump a UE 5.3 owned build's `ACharacter` fields and confirm whether a private native `bool bServerVerified` member is safe because it isn't in `Dumper-7` output."
  **Output:** Runs version-matched `Dumper-7` (recording build hash, UE 5.3, `LWC` double vectors). Explains that missing reflection output means only that the member lacks `UPROPERTY` annotation — not that it is absent from memory or authoritative. Instructs verifying native layout via disassembly/PDB and enforcing verification server-side via [game-server-security](../game-server-security/SKILL.md).

## Constraints

- Operate **only** on explicitly authorized builds, owned projects, or licensed SDKs; if scope or license terms are unclear, ask.
- Do not hardcode or reuse `UObject` member order, `GObjects`/`GWorld` RVAs, IL2CPP RVAs, or Source NetVar offsets across builds; record build ID and regeneration tool with every offset dump.
- Do not treat engine identification, reflected-schema extraction, or object-list visibility as proof of a vulnerability or server compromise.
- Do not assume Unity IL2CPP output equals original C# source or that Unreal reflection covers native-only fields.
