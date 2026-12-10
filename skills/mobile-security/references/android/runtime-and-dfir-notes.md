# Mobile Runtime Internals & Android Artifact Notes

Companion reference for [mobile-security](../../SKILL.md). Load when reversing multi-ABI native libraries, Flutter/Dart AOT snapshots, .NET MAUI blobs, or Android image artifacts.

## Multi-ABI `.so` & Shrunken Navigation XMLs
- Treat each `lib/<abi>/*.so`'s `.rodata` independently — builds may randomize keys, opcode maps, or ciphertexts per ABI.
- Cross-check `arm64-v8a` alongside `x86_64` to avoid SSE shuffle clutter; resolve R8-obfuscated `res/*.xml` (`R$navigation`, layouts) via `resources.arsc` IDs + `AXMLPrinter` (plus headless `idat -A` when no emulator is needed).

## Flutter / Dart 3.x Offline Snapshot Parsing
- Standard path: parse `libflutter.so` + `libapp.so` with `blutter` / `flutter-spy` (trace via `reFlutter`).
- Offline without `blutter`: parse Dart 3.x `_kDartIsolateSnapshotData` `String` cluster (LSB-first stop-bit `0x80` `(len<<1)|isTwoByte`, `ref_id = num_base_objects + 1 + idx`) and global `ObjectPool` (tags `0x01`/`0x11` BE stop-bit `0x80` `ReadRef`, `0x10` SLEB `IMM`, `0x02 0x41` 2-slot pair, `0x61`/`0x80` 0-payload; header length precedes slot `0`) to annotate x64 `[r15 + 0x0f + 8*idx]` loads directly.

## .NET MAUI / Xamarin Native Blobs
- Unpack `lib/<abi>/libassemblies.<abi>.blob.so` (`XABA` container + `XALZ` LZ4-compressed DLLs; skip the stub entry).
- Dump managed CIL async `MoveNext` directly in IDA 9.5, hash each ABI's blob slice if native `.rodata` AES-GCM payloads vary per ABI, and lift clean paths statically to sidestep silent anti-Frida (`maps`/`TracerPid`/`27042..27043`) state poisoning and post-commit zero-wipes.

## Android Image & Dual-Stage APK Artifact Triage
- Always read SQLite `-wal`/`-journal` raw or via immutable copies (`?immutable=1`) before `sqlite3.connect()` so auto-checkpoint does not drop unmerged rows.
- WhatsApp backup recovery (authorized artifacts): decrypt `WhatsApp/Databases/msgstore.db.crypt14` with `files/key[126:158]` via `AES-256-GCM` (`hlen=data[0]`, ciphertext `data[hlen+2:-16]`, 16-byte IV from protobuf tag `0x2a 0x10`, empty AAD -> `zlib.decompress`) and map `@lid` chats to phone JIDs through `jid_map`.
- Chrome Android Simple Cache `*_0`: magic `0xfcfb6d1ba7725c30`, version/key_len/hash header, URL key at `+20`; verify `persist.sys.timezone` alongside Chrome WebKit UTC timestamps.
- In `androguard` 4, silence log spam via `loguru.logger.disable("androguard")` and resolve R8-shrunk dispatch switches by adding `packed-switch-payload` code-unit targets to the `packed-switch` PC.
