# Companion RE MCP Server Catalog

Seven Model Context Protocol (MCP) servers that let an AI coding agent drive local reverse-engineering and dynamic-analysis tools (`LLM client <-> MCP server <-> local RE tool`).

Each server requires its underlying tool installed locally; register the MCP server in your client via stdio or HTTP using the upstream repository instructions.

## Servers

### 1. `ida-pro-mcp` — [mrexodia/ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp)
- **Requires:** IDA Pro 8.3+ / 9.x (Python 3)
- **Architecture:** IDA plugin (`127.0.0.1:13337/mcp`) + `ida-pro-mcp` / headless `idalib-mcp` stdio server
- **Capabilities:** list/search functions, decompile, disassemble, xrefs, rename, comment, types/structs, imports/exports/strings, byte/asm patching

### 2. `GhidraMCP` — [LaurieWired/GhidraMCP](https://github.com/LaurieWired/GhidraMCP)
- **Requires:** Ghidra + Python 3 bridge
- **Architecture:** Ghidra Java extension + `bridge_mcp_ghidra.py`
- **Capabilities:** decompile, list functions/classes/segments, rename symbols, imports/exports, memory reads, PCode queries

### 3. `binary_ninja_mcp` — [fosdickio/binary_ninja_mcp](https://github.com/fosdickio/binary_ninja_mcp)
- **Requires:** Binary Ninja (with Python plugin API)
- **Architecture:** BN plugin + MCP bridge
- **Capabilities:** HLIL decompilation, symbols, types, xrefs, comments/renames, headless batch analysis

### 4. `radare2-mcp` — [radareorg/radare2-mcp](https://github.com/radareorg/radare2-mcp)
- **Requires:** `radare2` in `PATH`
- **Architecture:** C stdio MCP server driving `r2pipe`
- **Capabilities:** full `r2` command surface (`afl`, `pdf`, `axt`, `s`, `wx`, etc.)

### 5. `x64dbgMCP` — [wasdubya/x64dbgMCP](https://github.com/wasdubya/x64dbgMCP)
- **Requires:** x64dbg / x32dbg on Windows + compiled `.dp64` / `.dp32` plugin (CMake build)
- **Capabilities:** live debugging — breakpoints, single-stepping, register/memory R/W, module/PEB/stack inspection, script commands

### 6. `frida-mcp` — [dnakov/frida-mcp](https://github.com/dnakov/frida-mcp)
- **Requires:** Python 3 with `frida` + reachable target process (desktop, Android `frida-server`, iOS gadget)
- **Capabilities:** attach/spawn, enumerate modules/exports/memory ranges, inject `Interceptor` JS hooks, dump memory

### 7. `ILSpy MCP` (`ICSharpCode.Decompiler` stdio wrapper)
- **Requires:** .NET 8/9 SDK + target CLR assembly (`.dll` / `.exe`)
- **Capabilities:** C# decompilation, ECMA-335 metadata tables, references/resources for Unity Mono, Xamarin/.NET MAUI, and desktop .NET binaries

## Tool <-> Skill Mapping

| MCP Server | Primary Use Cases | Companion Skills |
|---|---|---|
| `ida-pro-mcp` / `idalib-mcp` | Native PE/ELF/Mach-O, kernel drivers, VM protectors, crackmes | `reverse-engineering`, `cracking`, `vm-protector-re`, `windows-kernel` |
| `GhidraMCP` | Cross-platform binaries, firmware, ELF/Mach-O (free toolchain) | `reverse-engineering`, `linux-platform-security`, `mobile-security` |
| `binary_ninja_mcp` | Fast HLIL triage and headless scripting | `reverse-engineering`, `cracking-license-re`, `game-hacking` |
| `radare2-mcp` | CLI-first scripted triage across Linux/macOS/Windows | `reverse-engineering`, `ctf-workflow` |
| `x64dbgMCP` | Windows dynamic unpacking, anti-debug hiding (with ScyllaHide), runtime tracing | `vm-protector-re`, `cracking`, `windows-kernel`, `anti-cheat` |
| `frida-mcp` | Desktop & mobile dynamic instrumentation, API boundary hooks | `mobile-security`, `cracking`, `vm-protector-re`, `game-hacking` |
| `ILSpy MCP` | .NET / Unity Mono / Xamarin / MAUI managed assembly decompilation | `game-engine`, `reverse-engineering`, `mobile-security`, `cracking` |
