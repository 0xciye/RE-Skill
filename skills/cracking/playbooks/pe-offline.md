# Playbook: Windows PE Offline Triage Helper

## Applicability Signals
- Load only when analyzing **Windows PE** (`.exe`/`.dll`) binaries statically offline without a GUI debugger/IDA, or when unpacking archives on Windows PowerShell 5.1.

## Workflow with `scripts/pe_triage.py`
1. **Safe archive extraction:** for nested archives or PowerShell 5.1 (which splits `-pfoo.bar` at dots), run `python <skill>/scripts/pe_triage.py unpack <archive>` (always passes argv lists to `7z`/`zipfile`).
2. **Fast triage:** `pe_triage.py triage <bin>` collects SHA-256, section/entropy table, TLS callbacks, suspicious imports, `non_system_runtime_dlls`, PE overlay (`off/len/entropy/head`), and strings (excluding executable sections by default).
3. **Function-bounded disassembly:**
   - Small `.text` (`<= 12 KB`) or missing `.pdata` -> `pe_triage.py dump-all -o scratch/` (default `1200` insns/func; auto-pivots to `ep_rva` when the start of a `.pdata`-less section is encrypted).
   - Large `.text` -> `pe_triage.py xref <bin> "<string|0xRVA>" --dis` (supports `-`-prefixed queries, stops backward scan at non-printable bytes + `[rva-0x40, rva)` window for non-`NUL` slices) -> `dis <rva>` via `.pdata` bounds -> `hex <rva> <len>` (`--u32` for widened arrays).
4. **Live verification with MinGW/GCC runtime DLLs:** if triage flags `non_system_runtime_dlls` or the process exits `0xC0000135` -> run `pe_triage.py find-dlls` and prepend them to the child process `PATH`.

## Common Pitfalls (Windows Compiler Quirks)
- **Tiny C (`tcc`):** `.pdata` `BeginAddress` can sit ~8–16 bytes *after* the prologue -> allow small forward proximity matches when `call <rva>` misses right before entry.
- **MinGW `-O2`/`-O3`:** `main` often lands at the end of `.text` (`.text.startup`) while helpers/ciphers sit at the front -> always pivot from `xref`, never read linearly from `.text` start.
- **Trailing console pause:** append `\n` to stdin if the binary calls `getchar()` / `system("pause")` after printing results.
- **UPX-packed ELF without section headers on Windows:** use pure-Python NRV2B decompression reading `b_info` blocks after the magic header, reconstruct `PT_LOAD` from block `0`, and undo the x86-64 call/jmp filter (`ft = 0x49`, marker `cto`) before disassembling; if a GUI draws flags via a bitmap font (e.g., 5x7), check glyph tables and uppercase coercion (`a-z -> A-Z`) before finalizing the displayed string.
- **IAT-less GUI PE (3 sections, self-decrypting stub):** hook `LdrLoadDll` via Frida (breaking as soon as GUI DLLs like `uxtheme`/`dwmapi` load) to dump the full process image and terminate the PID without window interaction.
- **Startup/TLS anti-debug & pipe-ignoring TUI consoles:** launch unhooked (`Popen`), then attach or `ReadProcessMemory` while blocked on stdin to avoid corrupting load-time descriptor tables (or dump `MEM_PRIVATE` when injection is blocked); for TUIs ignoring stdin pipes, allocate a hidden console (`AllocConsole` + `ShowWindow(hwnd, 0)`) with inheritable `CONIN$`/`CONOUT$` handles via `CreateFileW` + `WriteConsoleInputW`/`ReadConsoleOutputCharacterW`.
- **Running pure-integer static x86-64 ELF slices on Windows:** after verifying zero `syscall`/`fs:`/`gs:`/libc usage, map `PT_LOAD` segments via `VirtualAlloc` at link base and invoke through an `-O2 -Wl,--image-base=0x140000000` (`sysv_abi`) wrapper; replace hot-loop VEH `int3` traps with 5-byte `jmp rel32` inline detours.
- **Large packed dumps & MSVC lambdas:** inside file-read hooks (`NtReadFile`), write directly to disk via `new File(..., "wb")` instead of pushing large buffers over IPC; locate `std::_Func_impl_no_alloc` lambda bodies via x64 RTTI COL (`sig == 1 && pSelf == col`) -> vftable slot 2.
