---
name: linux-platform-security
description: "Assess native Linux, SteamOS/Steam Deck, Wine/Proton (DXVK/vkd3d-proton), and WSL/WSL2 game-security boundaries covering per-thread credentials/capabilities, user namespaces, seccomp filters, LSM enforcement, /proc artifacts, and Linux memory forensics. Route ELF reversing to reverse-engineering and seccomp escapes to binary-exploitation."
---

# Linux, SteamOS, and Proton Platform Security

## When to use
- Distinguishing native ELF from Windows PE under Wine/Proton (incl. SteamOS/Steam Deck).
- Auditing Linux credentials, POSIX capabilities, user namespaces, `seccomp-bpf`, LSM (SELinux/AppArmor), `/proc/<pid>` exposure, `ptrace`, `LD_PRELOAD`.
- SteamOS/Deck specifics (immutable rootfs, Flatpak, Gamescope) or WSL1 vs WSL2 (VM) host/guest boundaries.
- Linux physical-memory acquisition/forensics (`LiME`, `AVML`, Volatility 3 + matched ISF profiles).
- **Route elsewhere:** ELF static/dynamic disasm, `strace`/`ltrace`, GDB/pwndbg, input-to-sink → [reverse-engineering](../reverse-engineering/SKILL.md); exploiting Linux memory corruption or `seccomp`/kernel escapes → [binary-exploitation](../binary-exploitation/SKILL.md); Vulkan/OpenGL capture → [graphics-api](../graphics-api/SKILL.md); PCIe DMA / `/sys/kernel/iommu_groups` → [dma-attack](../dma-attack/SKILL.md); Windows kernel → [windows-kernel](../windows-kernel/SKILL.md); AC enforcement → [anti-cheat](../anti-cheat/SKILL.md); disputed/cross-version → [research-rigor](../research-rigor/SKILL.md).

## 1. Baseline the execution stack
Record before interpreting any module list/crash/log (mark inaccessible `unknown`):
- Binary mode: native ELF vs PE under Wine/Proton (+ Wine/Proton version, prefix config, DLL overrides).
- Arch, kernel version, distro/SteamOS image, launch context (Steam Linux Runtime container, Flatpak, Gamescope, WSL1 translation vs WSL2 VM).
- Game build ID, component SHA-256, graphics stack/driver (Mesa/NVIDIA, DXVK, vkd3d-proton, Wayland/XWayland).
- Security policy state (capabilities, namespaces, seccomp mode, LSM enforcing/permissive/disabled, `kernel.yama.ptrace_scope`).

Keep four layers separate: **game code** · **Wine/Proton user-space** · **translation libs (DXVK/vkd3d-proton)** · **kernel behavior**. Proton is a Wine-based user-space layer — **neither** evidence of malicious virtualization **nor** proof Windows kernel components can execute.

## 2. Inspect privilege & isolation boundaries

| Surface | Kernel contract | Required check |
|---|---|---|
| Credentials & capabilities | Capabilities partition root privilege, **per-thread** (`CapInh`/`CapPrm`/`CapEff`/`CapBnd`/`CapAmb` in `/proc/<pid>/task/<tid>/status`) | Read effective creds + cap sets on the actual thread before asserting privilege |
| User namespaces | `UID 0` in a non-initial userns does **not** grant host-root | Inspect `/proc/<pid>/ns/user`, `uid_map`, `gid_map` + target's owning namespace |
| `seccomp-bpf` | Filters syscalls (+ arg registers, not pointer-dereferenced memory) — **not** a full sandbox | Record `Seccomp`/`Seccomp_filters`, dump filter rules where authorized, audit remaining allowed syscalls + shared resources |
| LSM policy | Kernel availability, enabled module list (`/sys/kernel/security/lsm`), active enforcing policy are distinct | Confirm actual active LSM + profile/mode — never assume from distro name |

Inspect within scope: `/proc/<pid>/{maps,mem,fd,exe,environ,status,mountinfo}`, `ptrace` (governed by `CAP_SYS_PTRACE`, Yama `ptrace_scope`, creds, LSM), linker injection (`LD_PRELOAD` — ignored on `AT_SECURE` transitions).

## 3. Model threats against matched benign controls
1. Frame every risk (unauthorized cross-process R/W, privileged-helper abuse (setuid/file-cap), untrusted shared objects, container/namespace misconfig) by the exact credential/namespace/LSM/target-object boundary crossed.
2. Compare module lists, env vars, diagnostic noise vs a **clean run of the same supported runtime + game build**. Expected benign: Wine builtin DLLs, DXVK/vkd3d-proton shims, Steam/MangoHud/Gamescope overlays, Flatpak portal mounts, supported launch options.
3. Verify suspicious library authenticity via path, digest, observed mapping (`/proc/<pid>/maps`), not basename.
4. For authorized memory forensics, match acquisition tool (`LiME` LKM or `AVML` user-space ELF) and Volatility ISF to the exact running kernel build/config.
5. **LKM `ftrace` syscall-hook checks:** hooks filtering `file->f_path.dentry->d_name.name` (e.g. `kmsg`, `kallsyms`, `ftrace_enabled`) on `__x64_sys_read`/`write`/`syslog` miss renamed device nodes (`mknod /tmp/x c 1 11` for `/dev/kmsg`), `mount --bind` aliases for `/proc`/`/sys`, and unhooked siblings (`readv`/`pread64`/`writev`/`pwrite64`/`sendfile`/`ia32`).
6. **OpenPrinting CUPS `CVE-2026-34990` (`≤ 2.4.16`, world-writable `cups.sock`):** coerce `CUPS-Create-Local-Printer` (`0x4028`) to `ipp://localhost:<port>/ipp/print` returning `401` + `WWW-Authenticate: Local trc="y"` (`localhost` triggers `cups_local_auth()` sending `Authorization: Local <cert>`, rotating ~5 min); race `0x4028` (`file:///<path>`) vs `CUPS-Add-Modify-Printer` (`0x4003`, `printer-is-shared=true`, `printer-is-temporary=false`) attaching minimal `*cupsFilter: "text/plain 0 gziptoany"` PPD, then print to write root-owned `0600` files (e.g. `/etc/cron.d/`).
7. **Dual-radio virtual Wi-Fi pivot (`mac80211_hwsim`):** pin management/VPN return routes on `eth0` before DHCP-joining `wlanX`; set spare radio unmanaged (`nmcli dev set <wlanY> managed no`) in monitor mode with `tcpdump -U 'not (type mgt subtype beacon)'` to capture peer cleartext without disrupting association.
8. **Unauth local X11 (`xhost LOCAL:`) & systemd `.path`:** even with Xorg `0600` `-auth`, probe `/tmp/.X11-unix/X0` with the 12-byte setup prefix (`<BxHHHHxx`, `'l', 11, 0, 0, 0`) — reply byte `0x01` confirms local access; diff WM configs (`/etc/xdg/openbox/rc.xml`) and inject keys via `ctypes` `libX11` + `libXtst` (`XTestFakeKeyEvent` — set `argtypes`/`restype = c_void_p` on 64-bit `XOpenDisplay`/`XFlush`/`XCloseDisplay` to prevent truncation `SIGSEGV`) when `xdotool` absent; enumerate `/etc/systemd/system/*.path` `PathModified=` hooks + timers/cron.
9. **Pre-zero CLI `--password` `argv` capture (`/proc` without `hidepid`):** clients (`clickhouse-client`) scrub `--password` ~30–50ms after `execve` (evading slow 1s `ps` loops) → enqueue a small burst of benign trigger items for the privileged timer/worker and poll `/proc/[0-9]*/cmdline` every ~5ms; separately list Kafka topics over `SASL_PLAINTEXT` listeners (broker ACLs can hide restricted topics from anonymous `PLAINTEXT`).
10. **Unmapped container `UID 0` bind-mount SUID escalation:** container root in initial userns (`CAP_CHOWN` + `CAP_FSETID`) with a host dir bind-mounted `rw` without `nosuid` (check host `mount` / `/proc/self/mountinfo`) → host-side write of owner-matched `.ssh/authorized_keys` into mounted home + copy host `/bin/bash` and `chown 0:0 && chmod 4755` from inside container → host `euid=0` via `bash -p` (pipe multi-command payloads into `ssh -T` stdin from Windows OpenSSH so double-quoted `$(...)` isn't expanded/`-c` split in the unprivileged shell; remove staged binary + key after).

## 4. Classify the outcome unambiguously
Don't lump startup/runtime errors into security events. Classify into one of six: **unsupported platform** · **runtime/Proton regression** · **graphics/shader failure** · **OS/container policy denial** · **account/service enforcement** · **supported security finding**. Include observer context, preserved evidence, benign alternatives, unresolved gaps; apply [research-rigor](../research-rigor/SKILL.md) to consequential conclusions.

## Constraints
- Operate **only** on authorized Linux hosts, containers, SteamOS devices, or memory images; if scope is unclear, ask.
- **Never** transplant Windows kernel offsets, Win32 callback contracts, `PiDDBCacheTable`/driver rules, or BSOD assumptions onto Linux/Wine/Proton findings.
- Don't infer host-root from in-namespace `UID 0`, full sandboxing from `seccomp` alone, active SELinux/AppArmor from a distro name, or malicious virtualization from Proton/Wine presence.
- Don't conclude a Proton startup failure is an account ban without checking launcher, media-codec, runtime, graphics, policy diagnostics first.
