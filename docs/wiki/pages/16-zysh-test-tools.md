# 16 — zysh, CLI tools, factory/test daemons and physical access

Static analysis only (round 5, 2026-12-04). Nothing here was run on the device. Answers Q-017 and the
"admin → root" question. Confidence: **[C]** confirmed in code/script, **[L]** likely, **[G]** guess.
Addresses are Ghidra addresses from `decompiled/all/*.c` (binaries in `firmware_fs/rootfs`).

## 1. zysh (admin's login shell)

**How admin gets it.** `beConfigBoot` (libzcfg_be, ~`FUN_0012fa20` area) writes each GUI account into
`/etc/passwd` with uid = gid = *index + 10 × group*; group 1 (high) gets `/bin/sh`, group 2 (medium, `admin`)
gets `/usr/bin/zysh`, group 3 `/bin/false`. Only the account literally named `root` gets uid 0. So **admin is a
non-root uid (≈2x)** and zysh runs with that uid. [C] `/usr/bin/zysh` is listed in `/etc/shells`, so dropbear
accepts it. [C]

**Reaching it.** Serial console (if `ttylogin=1`, see §4) or SSH. SSH needs Service.5 (SSH) mode ≠ "" in the
Zyxel firewall; dropbear itself is started at boot by `S19dropbear` (`RootLogin 0` → `-w`, root SSH login refused)
and the owner opened it LAN_ONLY. [C] Dropbear is started without `-j`/`-k`, so an admin SSH session can do TCP
port forwarding to services bound to 127.0.0.1 even though the shell is restricted. [L]

**Commands** (keyword table in `.rodata`): `configure`, `exit`, `history`, `clear`, `ping`, `traceroute`, `tcpdump`
(`-i`, `-w <write_file>`, `-r <read_file>`, `-n`, `-e`), `ifconfig`, `grep`, `more`, `zycli`, `wlan`, `pppoectl`,
`ethwanctl`, `voicedbgcli`, plus ~100 DAL object names (`cellwan*`, `firewall*`, `wlan*`, `user_account`, `tr69`, …)
with `--Param value` options, and `Routing/ATM/PTM/IP.Interface` object editors. No `sh`, `shell`, `debug` or
`sys` command exists. `wlan`, `pppoectl`, `ethwanctl`, `voicedbgcli` point to `/bin/<name>`, which is **not
shipped** (dead commands). [C]

**Execution paths.**
- `FUN_004038e0` / `FUN_00408b38`: fork + `execv("/bin/<cmd>", argv)` — no shell (ping, grep, more, zycli). [C]
- `FUN_00403a24`: `dlopen` of a module + `dlsym` handler. [C]
- `FUN_0040bba8` @0x40bba8: `snprintf("%s %s %s","traceroute",host,opts)` → **`system()`**. [C]
- `FUN_0040bcec` @0x40bcec: `"tcpdump %s"` built from the options → **`system()`** (64-byte buffer). [C]
- `FUN_0040bec0`: `system("/sbin/ifconfig")` (fixed). [C]

**Filtering.** The input loop `FUN_00406c54` @0x406c54 tokenises each line with libedit `tok_line` and rejects any
token containing `` ` ; & ^ < > $ | `` ("Error! Not support special character"). [C] Not filtered: **newline**, `( )`,
`* ? [ ]`, `\`, quotes, `#`, `{ }`. The loop explicitly supports an unfinished double-quoted argument continuing on
the next line (`tok_line` return 2), and upstream libedit keeps the newline inside the quoted word. [L] The
traceroute host is only checked by `validateServerName` (libzcfg_fe_dal @0x12fb1c), which accepts any string that
has a non-empty part after the first `.`. [C] Result: a newline can reach the `sh -c` string of `traceroute`
(and likely `tcpdump`) → **command execution as the admin uid**. [L — not tested]

**Privilege model is client-side.** `zyshPrivilege` (libzcfg_fe_dal @0x12d2e0) builds the allowed DAL list inside
the zysh process from `getPrivilegeData`. [C] The zcfg bus sockets in `/var/lib/.sock/` are created with
`chmod 0777` (`zcfg_msg_serverInit`, `zcfg_msg_sendAndGetReply` in libzcfg_msg; `zcmd.sh` also does
`chmod 777 /var/lib/.sock/`), and no `SO_PEERCRED`/uid check exists in libzcfg_msg, zcmd or libzcfg_be; the sender
EID is self-declared in the message. [C for perms/no check; L that zcmd trusts any local sender]

**Verdict (admin → root): yes, likely, in two steps** — (1) newline injection in zysh `traceroute` gives an admin-uid
shell; (2) any local uid can talk to zcmd (root) over the world-writable bus and set any object, including ones whose
back-end builds shell commands (F-711, F-712) or the supervisor/root password → root. Neither step tested. Note an
admin already has an equivalent root path through the web (F-701 + F-711); zysh adds an SSH/serial variant.

## 2. zycli, dalcmd/cfg, zconsole

- `zycli` (/bin): Zyxel object CLI (WAN service add/delete, NAT, trust domain, PPPoE). 30 `system()` calls
  (iptables/kill strings with `%s`), contains `mfgbtn &` / `killall mfgbtn` strings. Reached from zysh via
  `execv`; runs as the caller's uid, so its own `system()` calls cannot do more than the caller. [C/L]
- `dalcmd` and `cfg` are the **same binary** (byte-identical). Generic DAL front-end ("Usage: dalcmd …"), privilege
  from `getPrivilegeData`, talks to zcmd over the bus. Used by `/sbin/debug_project.sh`. Any local uid can run it;
  enforcement is client-side (see §1). [C]
- `zconsole`: log forwarder — opens a pty/klog, connects **out** to a log server over TCP, runs `sys atsh`.
  No listener; no init script starts it. [C]
- `esmd` (root, event/service manager) and `DiagFinisher` are zcfg clients; no listener of their own. [C]

## 3. Factory / test daemons

| Tool | Started by | Listens on | Auth | Worst case |
|---|---|---|---|---|
| `meta_tst` | **always**, `/etc/rc.d/S98meta_tst` (procd, root) [C] | normal boot: client of atcid's `/dev/adb_atci_socket`, waits for the text `calibration` (`FUN_0040f6a8`) and then enters normal-mode META (`FUN_004059f4`); META boot: `/dev/ttyGS0` + TCP listener `FUN_0040bbc8` [C] | none in protocol [L] | NVRAM read/write/backup/restore (IMEI lives here, F-113), `proinfo` write, reboot/recovery, modem boot mode [C strings] |
| `adbd_usb` | **always**, `usb.init` (S30) [C] | USB FunctionFS only (TCP only if `service.adb.tcp.port` set in `/etc/config/usb`) [C] | **none**: `FUN_00402c10` sets "ADB service enabled" =1 unconditionally, which also skips the setuid(2000) drop in `FUN_00406c70`; no AUTH/adb_keys code [C] | **root `/bin/sh`** (`FUN_0040ca5c`), file push/pull |
| `mtk_dut` | only `mtk_dut_*hostapd_start.sh`, which nothing calls [C] | TCP 9000 on br-lan (script args) | none (Sigma CAPI) | 505 `system()` calls, e.g. `FUN_0040e0b8` `"iwpriv %s set SSID=%s"` → root command injection [C pattern, L injectable] |
| `wfa_dut` / `wfa_ca` | `/sbin/sigma`, `/sbin/sigma_dut.sh` — not in rc.d, not called [C] | 8000 (apcli0) / 9000 (br-lan) | none | 162 `system()` / 9 `popen()` → root |
| `sigma_dut` | binary **not shipped**; only the wrapper script [C] | — | — | — |
| `ated` | nothing [C] | raw Ethernet on bridge, or TCP 7990 with `-t` [C usage text] | none | Wi-Fi EEPROM/flash read-write (`-x` disables) |
| `mtk_ia` | LuCI `telephony.lua` only (`mtk_ia "%s"` via `luci.sys.exec`) — LuCI is **not served** (no uhttpd) [C] | none (MIPC client) | — | sets IA APN, radio on/off |
| `mfgbtn` | nothing in init; string in `zycli` [C] | none | — | prints button/switch test results only |

**Gate for USB.** `usb.init` puts the controller in **OTG/device** mode only if MRD *Main Feature* bit 0 is set,
otherwise **host** mode — so on a retail unit adbd runs but no gadget can enumerate. [C] Bit 1 instead opens MTK ELT
modem logging on 0.0.0.0:10001 (`90_advanced_system_log_setting`). [C] Boot mode 0001 (META, chosen by the preloader
handshake) switches the gadget to `dualacm` + mass storage for `meta_tst`, and atcid then does not listen. [C]

**Remote/LAN start?** No shipped path starts mtk_dut/wfa_*/ated from the network. [C for scripts, L overall]
Related LAN surface: atcid TCP 17171 (unauthenticated, F-903) handles Quectel commands from `libql_atcmd`, e.g.
`AT+QADBCTL` (`quectel_at_qadbctl_hdlr` @0x1126f4) which writes `service_adb_enable` and runs
`/etc/init.d/usb.init restart` — it does **not** change OTG mode and adbd ignores that key, so it is a USB-restart
DoS, not ADB enable. [C] Other handlers with `system()` (`qxqcn`, `qeth`, `qftcmd`, `download_version`,
`quec_run_shell_cmd`) and whether atcid can forward `calibration` to meta_tst are **not reviewed yet** (new Q). [G]

## 4. Physical access

- **Serial (ttyS0, 921600)**: inittab runs `/usr/libexec/login.sh`; if `uci system.@system[0].ttylogin` ≠ 1 it
  execs **`/bin/ash --login` as root with no password**, else `/bin/login`. `ttylogin=1` is set by
  `uci-defaults/90_advanced_system_log_setting` on first boot. [C] With `/bin/login`, root's password is the one in
  the shipped `/etc/shadow` (firmware-wide, not per unit) unless zcmd rewrote it. [C/L]
- **post.sh fallback**: if zcmd is dead after 90 s, copies `/rom/etc/passwd`+`shadow` back and puts eth0/eth1 on
  br0 = 192.192.192.4. [C] It starts no new login service; dropbear (if running) still refuses root (`-w`), so the
  usable debug login is the serial one with the shipped root password. [L]
- **zyMultiboot**: unauthenticated LAN firmware/config load in a 10 s boot window — see F-055/F-610/F-611 (page 06).
- **Buttons** (`zybtnchk`, table @0x16208, handlers via event table @0x16120):
  - RESET held ≥ 5 s → handler 0x39e8: LED fast, `zcfgFeReqSend` reset-to-default, fallback `rm /xdata/*` + reboot. [C]
    The "short press = reboot" handler (0x371c) exists but is **not wired** in this build. [C]
  - WIFI button 3–10 s → WPS push (`FUN_001031bc`); held ≥ 10 s → Wi-Fi radio on/off (`FUN_00102bf8`). [C]
  - RESET held during power-on → `zcmd.sh` deletes `/xdata/zcfg_*` (clean boot, admin password back to sticker). [C]
  - No hidden combos or factory/test modes; `mfgbtn` is a separate test tool, not started. [C]

## 5. Impact and fixes

Impact: an admin (sticker password) with SSH or serial access can likely become root; any local code execution as any
uid can drive zcmd; physical USB gives a root shell only on units with MRD bit 0 set; serial gives root if
`ttylogin` is unset. meta_tst runs as root on every boot, waiting on a local trigger.

Fixes: escape/quote or `execv` traceroute/tcpdump in zysh and reject control characters (incl. `\n`) in the
tokenizer; real hostname validation; enforce privilege in zcmd using `SO_PEERCRED`, socket dir 0750/group-owned;
adbd: honour a disable flag, ADB RSA auth, drop to uid 2000; do not start `meta_tst` in normal boot; remove
mtk_dut/wfa_*/ated/sigma scripts and LuCI files from production images; default `ttylogin=1` in the image itself
and a per-unit root password; dropbear `-j -k` for restricted accounts.

## 6. Safe read-only checks (as root, on the device)

`uci -q get system.@system[0].ttylogin` · `cat /sys/devices/platform/11201000.usb/mode` ·
`sys atsh | grep "Main Feature"` · `hexdump -v /proc/device-tree/chosen/atag,boot` ·
`ps w | grep -E 'meta_tst|adbd_usb|mtk_dut|wfa_|ated|zconsole|mfgbtn'` ·
`grep Uid /proc/$(pidof adbd_usb)/status` · `ls -ld /var/lib/.sock; ls -l /var/lib/.sock` ·
`cut -d: -f1,3,4,7 /etc/passwd` (no hash field) · `ls -l /dev/adb_atci_socket` · `netstat -lnp`.
