# Network Recon & Remote Client Field Edge Cases

Companion reference for [network-recon-osint](../SKILL.md).

- **Windows VPN & active sweep ergonomics:** on IPv6-disabled Windows hosts, `OpenVPN 2.7` aborts on `netsh interface ipv6` unless passed `--pull-filter ignore "ifconfig-ipv6" --pull-filter ignore "route-ipv6" --pull-filter ignore "tun-ipv6"` (Wintun is removed; `ovpn-dco` falls back to `tap-windows6`); prefer threaded Python `socket.connect_ex` for broad sweeps on filtered ranges, reserving `nmap -sT -sV -sC` for open ports.
- **Headless `aardwolf` (`0.2.17`) vs `xrdp`:** set `conn.target.autologon_confirm = False` (`xrdp` omits `SAVE_SESSION_INFO`), disable `clipboard_use_pyperclip` and `bulk_compression_max_type`, and decode slow-path `PDUTYPE.DATAPDU` (`ptype & 0x0f == 7`, `pduType2 == 2` at byte offset `14`, `updateType == 1`) with `rectconvert()` because `aardwolf` renders fast-path bitmaps only.
- **Windows OpenSSH `SSH_ASKPASS` `.cmd` trap:** `<nul set /p=<pw>` returns `ERRORLEVEL 1` at EOF on Windows, causing `ssh.exe` (`SSH_ASKPASS_REQUIRE=force`) to reject the helper output and trip `fail2ban` -> emit `echo <pw>` (OpenSSH strips trailing `\r\n`) or append `& exit /b 0`, and check `/etc/fail2ban/jail.local` before repeated retries.
