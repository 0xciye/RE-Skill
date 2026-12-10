# PyGhidra Scripting via ReVa MCP

Companion reference to [reverse-engineering](../SKILL.md). Applies specifically when driving Ghidra through a PyGhidra-backed ReVa MCP server (see [reverse-engineering-assistant](https://github.com/cyberkaida/reverse-engineering-assistant) and [ReVa PyGhidra refs](reva-pyghidra/)).

## Runtime gate

`run-script` requires Ghidra launched under **PyGhidra**:
- Supported: `mcp-reva` (stdio), `pyghidra-gui`, `reva_headless_server.py`.
- Unsupported: plain `ghidraRun` raises `PyGhidraNotAvailableException`. Report relaunch instructions — do not retry. The four file-management tools still work without PyGhidra.

## Tool contract

| Tool | Use when |
|---|---|
| `run-script` | Existing ReVa tools lack a custom predicate, multi-call batching is needed, or raw Ghidra API (`DecompInterface`, P-Code, `AddressSet`, `BinaryReader`) is required. Prefer dedicated structured ReVa tools for standard list/decompile/xref lookups. |
| `list-scripts` | Check existing saved scripts before creating a new one (paginated, filterable). |
| `read-script` | Inspect lines (`cat -n`, `offset`/`limit`, `truncated`) before modifying. |
| `write-script` | Persist a proven prototype as `.py` (`overwrite: true` to replace). |
| `edit-script` | Apply a uniquely matching `old_string` → `new_string` patch (`replace_all: true` if intentional). |

## Execution rules

1. **Pre-bound globals (do not import or redefine):** `currentProgram` (selected by `programPath`), `currentAddress`, `currentSelection`, `currentHighlight`, `monitor`, `state`, and `FlatProgramAPI` helpers (`toAddr`, `getFunctionAt`, `getFunctionContaining`, `getSymbolAt`, `getInstructionAt`, `getDataAt`, `getReferencesTo`, `getReferencesFrom`, `createLabel`, `setEOLComment`, `find`, `findBytes`, `clearListing`).
2. **Inline header:** `run-script(code=...)` prepends `# @runtime PyGhidra\n` automatically; omit it inline.
3. **Explicit transactions for writes:** ReVa does not auto-open a transaction (unlike GUI GhidraScripts). Read-only scripts need none; every mutation must wrap `startTransaction` / `endTransaction` or it throws `IllegalStateException: not in transaction`:
   ```python
   tx = currentProgram.startTransaction("Rename helper batch")
   try:
       # mutate symbols/types/comments
       currentProgram.endTransaction(tx, True)
   except Exception:
       currentProgram.endTransaction(tx, False)
       raise
   ```
4. **Cooperative cancellation:** check `if monitor.isCancelled(): break` inside loops so the default 60 s timeout (`timeoutSeconds` override) can halt cleanly instead of leaving the session busy with `timedOut: true`.
5. **Output budget and errors:** stdout and stderr are capped at 64 K chars each (`SCRIPT_OUTPUT_CHAR_LIMIT`, flagged via `stdoutTruncated` / `stderrTruncated`). Use `print()` (not logging frameworks) with terse line-per-record or JSON output. Python tracebacks return `success: false` inside `stderr` — they do not raise an MCP transport error.
6. **Common JPype / Ghidra pitfalls:**
   - Legacy iterators (some `SymbolIterator` / `ReferenceIterator` APIs) require `while it.hasNext(): x = it.next()` rather than Python `for`. (`FunctionManager.getFunctions(True)` is directly iterable.)
   - Java `byte` is signed (`-128..127`); allocate via `buf = jpype.JByte[16]` and mask `b & 0xff`.
   - Construct one `DecompInterface`, call `openProgram(currentProgram)`, reuse across loops, and always call `decomp.dispose()` in `finally`.

## Reusable snippets

Core handles:
```python
listing = currentProgram.getListing()
memory  = currentProgram.getMemory()
fm      = currentProgram.getFunctionManager()
st      = currentProgram.getSymbolTable()
rm      = currentProgram.getReferenceManager()
dtm     = currentProgram.getDataTypeManager()
from ghidra.program.model.symbol import SourceType
from ghidra.app.decompiler import DecompInterface
```

Batch decompile pattern:
```python
import json
decomp = DecompInterface()
decomp.openProgram(currentProgram)
hits = []
try:
    for f in currentProgram.getFunctionManager().getFunctions(True):
        if monitor.isCancelled():
            break
        res = decomp.decompileFunction(f, 30, monitor)
        if res.decompileCompleted() and "memcpy" in res.getDecompiledFunction().getC():
            hits.append({"addr": str(f.getEntryPoint()), "name": f.getName()})
finally:
    decomp.dispose()
print(json.dumps(hits))
```

Deeper API references live in ReVa's bundled tree: `flat-api.md`, `decompiler-pcode.md`, `jpype-interop.md`, `persistent-scripts.md`, and `recipes.md` under [pyghidra-scripting/references](reva-pyghidra/).
