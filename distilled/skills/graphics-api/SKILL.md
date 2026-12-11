---
name: graphics-api
description: "Analyze Direct3D 9/11/12, DXGI, OpenGL, and Vulkan rendering hooks, Dear ImGui overlays, world-to-screen projection, shader/output-merger depth-state evidence, screenshot capture layers (PrintWindow, Desktop Duplication, Present, readback), and OBS capture pipelines. Route cheat threat modeling to game-hacking."
---

# Graphics API Hooking, Overlays, and Capture Evidence

## When to use
- Locating API hook points or integrating Dear ImGui overlays (D3D9/11/12, OpenGL, Vulkan, external transparent windows, Kiero).
- Applying World-to-Screen (W2S) clip-space projection with behind-camera gating.
- Debugging frames/shaders/depth-stencil visibility with RenderDoc, PIX for Windows, NVIDIA Nsight.
- Determining what a screenshot/capture backend (`PrintWindow`, Desktop Duplication, WGC, BitBlt, swap-chain `Present`, render-target readback, `SetWindowDisplayAffinity`) actually proves.
- Mapping OBS capture modes (Game Capture, Window Capture, Display Capture, Virtual Camera) and their observable signals.
- **Route elsewhere:** cheat threat modeling + YOLO/TensorRT training → [game-hacking](../game-hacking/SKILL.md); engine-owned rendering classes/cameras → [game-engine](../game-engine/SKILL.md); detection scoring/enforcement → [anti-cheat](../anti-cheat/SKILL.md); Android `ANativeWindow`/GLES overlay hooks → [mobile-security](../mobile-security/SKILL.md); DXVK/vkd3d-proton Linux stacks → [linux-platform-security](../linux-platform-security/SKILL.md).

## 1. Baseline the graphics & capture stack
Record before concluding or hooking: graphics API & version, GPU driver, OS build, windowed/borderless/fullscreen, presentation model (DXGI flip-model, DirectFlip, Independent Flip depend on config — don't hardcode compositor assumptions), HDR/SDR, monitor/DPI, compositor, sync model, capture backend, cursor handling, tool version. Keep five surfaces strictly separate: **application render target** · **presentation queue** · **compositor output** · **physical display** · **captured image**.

## 2. Hook points, overlays, ImGui (authorized builds/research)

| API | Primary present/submit points | Draw points | Notes |
|---|---|---|---|
| Direct3D 9 | `IDirect3DDevice9::EndScene` (~vtable 42), `Present` (~17), `Reset` | `DrawIndexedPrimitive` | Release/recreate ImGui resources across `Reset` |
| Direct3D 11 | `IDXGISwapChain::Present` (~vtable 8) | `ID3D11DeviceContext::Draw`, `DrawIndexed` | Verify vtable vs SDK/binary; recreate RTV on `ResizeBuffers` |
| Direct3D 12 | `IDXGISwapChain::Present` (~vtable 8), `ID3D12CommandQueue::ExecuteCommandLists` | `DrawInstanced`, `DrawIndexedInstanced` | Needs command queue + dedicated descriptor heap + fence sync |
| OpenGL | `wglSwapBuffers` (Win32) | `glDrawElements`, `glDrawArrays` (legacy `glBegin`/`glEnd`) | Windows `SwapBuffers` is a GDI contract — don't assume hook-wrapper symbol parity |
| Vulkan | `vkQueuePresentKHR`, `vkCreateSwapchainKHR` | `vkCmdDraw`, `vkCmdDrawIndexed` | Explicit instance/device layers via manifest; enable validation & sync-validation (preserve VUIDs + SDK version — validation error ≠ anti-abuse verdict) |

- Cross-API discovery: **Kiero** (DX9/10/11/12, OpenGL, Vulkan), Universal ImGui Hook.
- **DX11 `Present` + Dear ImGui lifecycle:** derive device/context/`HWND` from swap chain once → `ImGui_ImplWin32_Init(hwnd)` + `ImGui_ImplDX11_Init(device, context)` → chain `WndProc` (return early when `ImGui_ImplWin32_WndProcHandler` consumes input, else `CallWindowProc(oWndProc, ...)`) → per frame `NewFrame` → build UI → `ImGui::Render()` → bind RTV → `ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData())` → `oPresent(sc, syncInterval, flags)`. Save original vtable/prologue bytes; restore both hook and `WndProc` in a single shutdown/failure cleanup path after quiescing calls.
- **Non-hook overlay surfaces:** external transparent window (`WS_EX_LAYERED | WS_EX_TRANSPARENT` + `SetLayeredWindowAttributes`, D2D/GDI+/DX synced to game rect/DPI); DWM composition hook (higher privilege; observability depends on compositor/collector); existing overlay hosts (Steam/GeForce Experience hijack).
- **Hook-integrity review surface:** defensive checks examine VTable pointers, `.text` integrity, call-stack provenance, loaded capture DLLs (counter-techniques: trampolines, HWBPs, timing changes).

## 3. World-to-Screen (canonical)
Verify matrix layout (row- vs column-major), handedness, clip-Z range against the target engine before indexing (extract from constant buffers, engine camera objects, or validated signatures). Column-major clip transform with behind-camera guard:

```cpp
// Row-major layout (e.g. Source): compute c.x/y/w across m[0..3], m[4..7], m[12..15] instead.
// Flip Y from NDC [-1, 1] (up) to screen [0, H] (down); clamp off-screen coords before drawing.
bool WorldToScreen(const Vec3& w, const float m[16], float vpW, float vpH, Vec2& out) {
    float cx = w.x * m[0] + w.y * m[4] + w.z * m[8]  + m[12];
    float cy = w.x * m[1] + w.y * m[5] + w.z * m[9]  + m[13];
    float cw = w.x * m[3] + w.y * m[7] + w.z * m[11] + m[15];
    if (cw < 0.1f) return false;
    float ndcX = cx / cw, ndcY = cy / cw;
    out.x = (vpW * 0.5f) * (ndcX + 1.0f);
    out.y = (vpH * 0.5f) * (1.0f - ndcY);
    return true;
}
```

## 4. Shader, depth-state, screenshot evidence
- **Frame debuggers:** PIX for Windows (D3D12 capture/GPU profile/shader debug), RenderDoc (multi-API open-source), NVIDIA Nsight (profiling/shader debug).
- **Shader & depth-test rule:** a pixel shader returning a solid color/alpha does **not** by itself bypass depth testing — D3D's output-merger combines pixel-shader output with blend state, depth/stencil state, bound resources. Preserve shader hash/bytecode, pipeline & depth-stencil state, bound targets, draw order, event context; compare vs expected passes (incl. debug/accessibility modes).
- **Screenshot layer contracts:**

| Capture path | Covers & documented limit |
|---|---|
| Window/DC (`PrintWindow`) | Asks owning app to render into DC — **not** proof of physical display pixels |
| Desktop Duplication | Output-level desktop frames + metadata, subject to protected-content limits; log output index + cursor metadata |
| Swap-chain `Present` hook | Records submission call only; DXGI queues may discard frames — `Present` ≠ shown on monitor |
| Render-target readback | Resource state at a sync point; later composition/display relationship shown separately |

- **Exclusion misconceptions:** `SetWindowDisplayAffinity` is a capture-control flag, **not** strict content protection (Microsoft disclaims universal unobservability). `IDXGIOutput::FindClosestMatchingMode` picks a display mode — it does **not** allocate a hardware overlay plane or hide content. Always run owned known-content controls to tell capture failure, stale frames, output mismatch, HDR/protected content, and missing overlays apart. Scheduled snapshots cover their sampling instants only.

## 5. OBS capture modes & collection signals
Identify the actual OBS source, backend, OS/OBS version, target API — never assume every capture uses Desktop Duplication:
- **Game Capture:** injects `obs-graphics-hook64.dll` (or 32-bit) into supported APIs, typically passes frames via shared GPU resources (`ID3D11Texture2D` shared handle — not necessarily full CPU readback). Pre-composition, low latency.
- **Window Capture:** selectable backends incl. **BitBlt** and **Windows Graphics Capture (WGC)** without the game-capture hook; occlusion/cursor/HDR/latency vary.
- **Display Capture:** monitor capture via Desktop Duplication or WGC; subject to protected content and hardware overlays.
- **Virtual Camera:** registers `obs-virtualcam` media device consumable by another local process.
- **Typical CV frame-readback path** (stage-by-stage percentile latency + dropped-frame measurement — never assume fixed cross-hardware budgets): `Present hook copy → shared GPU texture → staging texture + Map/Unmap readback (or OBS obs_source_frame callback, or NDI Processing.NDI.Lib.*.dll / capture card to 2nd PC) → ROI crop → inference`.
- **Observable signals** (all **contextual collection signals**, not proof of cheating — correlate via [anti-cheat](../anti-cheat/SKILL.md)): `obs-graphics-hook64.dll`, `Present` hook/detour, repeated staging/shared-texture copies (efficient tools reuse textures), GPU→CPU `Map`/`Unmap` sync anomalies, cross-process DXGI shared handles, `Processing.NDI.Lib.*.dll`, `obs-virtualcam`.

## Constraints
- Operate **only** on authorized applications, owned test harnesses, or supplied captures; if scope is unclear, ask.
- Don't equate a `Present` call, render-target readback, `PrintWindow` image, Desktop Duplication output, and physical display pixels.
- Don't cite a black/missing/stale frame, `obs-graphics-hook64.dll`, or a Vulkan VUID as standalone evidence of concealment or cheating.
- Don't leak hooks, `WndProc` replacements, or RTVs across device reset/resize/teardown; never assume fixed hardcoded vtable slots without verifying on the target API/runtime.
