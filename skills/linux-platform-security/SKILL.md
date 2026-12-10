---
name: linux-platform-security
description: "Assess native Linux, SteamOS/Steam Deck, Wine/Proton (DXVK/vkd3d-proton), and WSL/WSL2 game-security boundaries covering per-thread credentials/capabilities, user namespaces, seccomp filters, LSM enforcement, /proc artifacts, and Linux memory forensics. Route ELF reversing to reverse-engineering and seccomp escapes to binary-exploitation."
---

# Linux, SteamOS, and Proton Platform Security

## Goal

Establish the exact Linux, Wine/Proton, SteamOS, or WSL execution stack and kernel privilege/isolation boundaries before interpreting runtime artifacts, startup failures, or telemetry, avoiding invalid transplants of Windows kernel assumptions.

## When to use

- Distinguishing native Linux ELF execution from Windows PE execution running under Wine or Proton (including SteamOS / Steam Deck).
- Auditing Linux credentials, POSIX capabilities, user namespaces, `seccomp-bpf` filters, LSM policies (SELinux/AppArmor), `/proc/<pid>` exposure, `ptrace`, or `LD_PRELOAD` boundaries.
- Reviewing SteamOS/Steam Deck specifics (immutable/read-only rootfs, Flatpak userspace, Gamescope) or WSL1 vs WSL2 (VM) host/guest boundaries.
- Planning Linux physical-memory acquisition/forensics (`LiME`, `AVML`, Volatility 3 with matched Linux symbols/ISF profiles).
- **Route elsewhere:** ELF static/dynamic disassembly, `strace`/`ltrace`, GDB/pwndbg, and input-to-sink vuln tracing → [reverse-engineering](../reverse-engineering/SKILL.md); exploiting Linux memory corruption or crafting `seccomp`/kernel escapes → [binary-exploitation](../binary-exploitation/SKILL.md); Vulkan/OpenGL capture and rendering contracts → [graphics-api](../graphics-api/SKILL.md); PCIe DMA and Linux `/sys/kernel/iommu_groups` hardware isolation → [dma-attack](../dma-attack/SKILL.md); Windows kernel internals → [windows-kernel](../windows-kernel/SKILL.md); anti-cheat enforcement policy → [anti-cheat](../anti-cheat/SKILL.md); disputed/cross-version claims → [research-rigor](../research-rigor/SKILL.md).

## Instructions

### 1. Baseline the execution stack

Record before interpreting any module list, crash, or log (mark inaccessible state `unknown`):
- Binary mode: native ELF vs Windows PE under Wine/Proton (plus Wine/Proton version, prefix config, DLL overrides)
- Architecture, kernel version, distribution / SteamOS image version, launch context (Steam Linux Runtime container, Flatpak, Gamescope session, WSL1 translation vs WSL2 lightweight VM)
- Game build ID, component SHA-256 hashes where relevant, graphics stack/driver (Mesa/NVIDIA, DXVK, vkd3d-proton, Wayland/XWayland)
- Active security policy state (capabilities, namespaces, seccomp mode, LSM enforcing/permissive/disabled, `kernel.yama.ptrace_scope`)

Keep four runtime layers separate: **game code** · **Wine/Proton user-space** · **translation libraries (DXVK/vkd3d-proton)** · **Linux kernel behavior**. Treat Proton as a Wine-based user-space compatibility layer — its presence is **neither** evidence of malicious virtualization **nor** proof that Windows kernel components/drivers can execute.

### 2. Inspect privilege and isolation boundaries accurately

| Surface | Kernel contract | Required check |
|---|---|---|
| Credentials & capabilities | Capabilities partition root privileges and are **per-thread** attributes (`CapInh`/`CapPrm`/`CapEff`/`CapBnd`/`CapAmb` in `/proc/<pid>/task/<tid>/status`) | Read effective creds + capability sets on the actual thread before asserting privilege |
| User namespaces | `UID 0` inside a non-initial userns does **not** automatically grant host-root authority | Inspect `/proc/<pid>/ns/user`, `uid_map`, `gid_map` alongside target object's owning namespace |
| `seccomp-bpf` | Filters syscalls (and arg registers, not pointer-dereferenced memory safely) to shrink attack surface — **not** a complete sandbox | Record `Seccomp`/`Seccomp_filters` status, dump filter rules where authorized, and audit remaining allowed syscalls & shared resources |
| LSM policy | Kernel compilation availability, enabled module list (`/sys/kernel/security/lsm`), and active enforcing policy are distinct | Confirm actual active LSM and profile/mode — never assume SELinux or AppArmor purely from distro name |

Inspect process inspection surfaces strictly within scope: `/proc/<pid>/{maps,mem,fd,exe,environ,status,mountinfo}`, `ptrace` attachment (governed by `CAP_SYS_PTRACE`, Yama `ptrace_scope`, credentials, and LSM), and dynamic linker injection (`LD_PRELOAD` — ignored on secure-execution `AT_SECURE` transitions).

### 3. Model threats against matched benign controls

1. Frame every risk — unauthorized cross-process read/write, privileged helper abuse (setuid/file-cap binaries), untrusted shared objects, container/namespace misconfiguration — by the **exact credential, namespace, LSM policy, and target-object boundary** crossed.
2. Compare module lists, environment variables, and diagnostic noise against a **clean run of the same supported runtime + game build**. Expected benign artifacts include Wine builtin DLLs, DXVK/vkd3d-proton shims, Steam/MangoHud/Gamescope overlays, Flatpak portal mounts, and supported launch options.
3. Verify suspicious library authenticity via file path, digest, and observed memory mapping (`/proc/<pid>/maps`), not basename alone.
4. For authorized memory forensics, match the acquisition tool (`LiME` kernel module or `AVML` user-space ELF) and Volatility Linux Intermediate Symbol Table (ISF) to the exact running kernel build/config.
5. **LKM `ftrace` syscall-hook checks:** hooks filtering `file->f_path.dentry->d_name.name` (e.g. `kmsg`, `kallsyms`, `ftrace_enabled`) on `__x64_sys_read`/`write`/`syslog` miss renamed device nodes (`mknod /tmp/x c 1 11` for `/dev/kmsg`), `mount --bind` aliases for `/proc`/`/sys` files, and unhooked sibling syscalls (`readv`/`pread64`/`writev`/`pwrite64`/`sendfile`/`ia32`).
6. **OpenPrinting CUPS `CVE-2026-34990` (`≤ 2.4.16`, world-writable `cups.sock`):** coerce `CUPS-Create-Local-Printer` (`0x4028`) to `ipp://localhost:<port>/ipp/print` returning `401` + `WWW-Authenticate: Local trc="y"` (`localhost` triggers `cups_local_auth()` sending `Authorization: Local <cert>`, rotating ~5 min); race `0x4028` (`file:///<path>`) against `CUPS-Add-Modify-Printer` (`0x4003`, `printer-is-shared=true`, `printer-is-temporary=false`) attaching a minimal `*cupsFilter: "text/plain 0 gziptoany"` PPD, then print to write root-owned `0600` files (e.g. `/etc/cron.d/`).
7. **Dual-radio virtual Wi-Fi pivoting (`mac80211_hwsim`):** pin management/VPN return routes on `eth0` before DHCP-joining `wlanX`; set the spare radio unmanaged (`nmcli dev set <wlanY> managed no`) in monitor mode with `tcpdump -U 'not (type mgt subtype beacon)'` to capture peer cleartext traffic without disrupting association.
8. **Unauth local X11 (`xhost LOCAL:`) & systemd `.path` units:** even when Xorg runs with `0600` `-auth`, probe `/tmp/.X11-unix/X0` with the 12-byte setup prefix (`<BxHHHHxx`, `'l', 11, 0, 0, 0`) — reply byte `0x01` confirms local access; diff WM configs (e.g. `/etc/xdg/openbox/rc.xml`) and inject keys via `ctypes` `libX11` + `libXtst` (`XTestFakeKeyEvent` — set `argtypes`/`restype = c_void_p` on 64-bit `XOpenDisplay`/`XFlush`/`XCloseDisplay` to prevent truncation `SIGSEGV`) when `xdotool` is absent, and enumerate `/etc/systemd/system/*.path` `PathModified=` hooks alongside timers/cron.
9. **Pre-zero CLI `--password` `argv` capture (`/proc` without `hidepid`):** clients such as `clickhouse-client` scrub `--password` from `argv` ~30–50ms after `execve` (evading slow 1s `ps` loops) → enqueue a small burst of benign trigger items for the privileged timer/worker and poll `/proc/[0-9]*/cmdline` every ~5ms; separately list Kafka topics over `SASL_PLAINTEXT` listeners because broker ACLs can hide restricted topics from anonymous `PLAINTEXT` queries.
10. **Unmapped container `UID 0` bind-mount SUID escalation:** when a container runs as root in the initial user namespace (`CAP_CHOWN` + `CAP_FSETID`) with a host directory bind-mounted `rw` without `nosuid` (check host `mount` / container `/proc/self/mountinfo`), host-side access (e.g. writing an owner-matched `.ssh/authorized_keys` into a mounted home dir) plus copying the host's `/bin/bash` and applying `chown 0:0 && chmod 4755` from inside the container yields host `euid=0` via `bash -p` (pipe multi-command payloads into `ssh -T` stdin from Windows OpenSSH so double-quoted `$(...)` isn't expanded or `-c` split inside the unprivileged shell; remove staged binary and key afterward).

### 4. Classify the outcome unambiguously

Do not lump startup or runtime errors into security events. Classify observations into one of six distinct outcomes: **unsupported platform** · **runtime/Proton regression** · **graphics/shader failure** · **OS/container policy denial** · **account/service enforcement** · **supported security finding**. Include observer context, preserved evidence, benign alternatives, and unresolved gaps; apply [research-rigor](../research-rigor/SKILL.md) to consequential conclusions.

## Examples

- **Input:** "Our Windows telemetry collector reports missing `PsSetLoadImageNotifyRoutine` events, unexpected `dxgi.dll` (DXVK), and `UID 0` inside a Steam Deck Flatpak/container run — flag as kernel bypass + root exploit."
  **Output:** Reject both findings. Proton runs Windows user-space PE binaries atop Linux; a Windows kernel notify callback does not execute inside Proton (expected unsupported-platform gap). Verify `dxgi.dll` hash/path against the shipped DXVK version in that Proton build as a benign translation library. Inspect `/proc/<pid>/ns/user` and `uid_map` — `UID 0` mapped inside a user namespace does not grant host root or SteamOS write authority.
- **Input:** "A native Linux dedicated server fails to start after hardening with a `seccomp-bpf` allowlist — check if `NoNewPrivs: 1` + seccomp alone blocks reading adjacent tenant save files in `/srv/saves`."
  **Output:** Seccomp restricts syscalls, not path-level discretionary/mandatory access when `openat`/`read` remain allowed for normal server I/O. Check filesystem UID/GID permissions, mount namespace isolation, and enforcing AppArmor/SELinux policy in addition to checking `dmesg`/`auditd` for the syscall causing startup failure (distinguishing policy denial from crash).

## Constraints

- Operate **only** on explicitly authorized Linux hosts, containers, SteamOS devices, or memory images; if scope is unclear, ask.
- **Never** transplant Windows kernel structure offsets, Win32 callback contracts, `PiDDBCacheTable`/driver rules, or BSOD assumptions onto Linux or Wine/Proton findings.
- Do not infer host-root compromise from an in-namespace `UID 0`, full sandboxing from `seccomp` alone, active SELinux/AppArmor enforcement from a distro name, or malicious virtualization from Proton/Wine presence.
- Do not conclude that a startup failure under Proton indicates an account ban without checking launcher, media-codec, runtime, graphics, and policy diagnostics first.
