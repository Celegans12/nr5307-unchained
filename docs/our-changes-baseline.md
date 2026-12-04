# Zyxel NR5307 — settings before any changes (4 Dec 2026)

Firmware: V1.00(ACJG.1)NR53_b17D0430, hardware A0A.

Values recorded before rooting, so every change can be put back.

| Setting | Original value | How to restore (root shell) |
|---|---|---|
| DDNS | Enable=false, provider userdefined, all fields empty | already restored automatically after each command run |
| SSH service mode `Device.X_ZYXEL_RemoteManagement.Service.5.Mode` | `""` (off) | `ztr69cli set Device.X_ZYXEL_RemoteManagement.Service.5.Mode=` |
| SSH authorized key `/etc/dropbear/authorized_keys` | empty (0 bytes, RAM only) | reboot wipes it, or `: > /etc/dropbear/authorized_keys` |
| WPS | 5 GHz on, 2.4 GHz on | turned off on 5 GHz via web UI on 4 Dec |
| LAN DNS | DNS Proxy (forwarded to Odido 84.241.227.85/86) | set to Static 1.1.1.1 / 9.9.9.9 via web UI on 4 Dec |

Recorded 11:21, before any of these were changed:

| Setting | Original value | Restore command |
|---|---|---|
| TR-069 `Device.ManagementServer.EnableCWMP` | `1` | `ztr69cli set Device.ManagementServer.EnableCWMP=1` |
| Odido management APN `Device.Cellular.AccessPoint.2.Enable` (APN `fwamanagement01.indetel.net`) | `1` | `ztr69cli set Device.Cellular.AccessPoint.2.Enable=1` |
| `Device.X_ZYXEL_Online_FW_Upgrade.Enable` | `0` | `ztr69cli set Device.X_ZYXEL_Online_FW_Upgrade.Enable=0` |
| `Device.X_ZYXEL_Periodic_Online_FW_Upgrade.PeriodicCheckEnable` | `1` | `ztr69cli set Device.X_ZYXEL_Periodic_Online_FW_Upgrade.PeriodicCheckEnable=1` |
| `Device.X_ZYXEL_LifeMoteAgent.Enable` | `0` | (unchanged) |
| `Device.Cellular.Interface.1.X_ZYXEL_PreferredBands` | `Auto` | `ztr69cli set Device.Cellular.Interface.1.X_ZYXEL_PreferredBands=Auto` |
| root / supervisor passwords | factory (unknown) | factory reset only |

Original /etc/crontab includes `0 1 * * * /usr/bin/periodic_FOTA 4385` (nightly firmware check at 01:00).

Active firmware slot: b (`boot -> boot_b`, `rootfs -> rootfs_b`). Full eMMC image in `flash_dump_20261204\`.

## Changes made on 4 Dec 2026 (11:14–12:50)

1. SSH key `~\.ssh\nr5307_ed25519.pub` written to `/etc/dropbear/authorized_keys` (RAM; gone after reboot).
2. `Service.5.Mode` (SSH) `""` → `LAN_ONLY`.
3. `ManagementServer.EnableCWMP` 1 → 0, `Cellular.AccessPoint.2.Enable` 1 → 0,
   `Periodic_Online_FW_Upgrade.PeriodicCheckEnable` 1 → 0.
4. DDNS used temporarily to run commands; left as found (off, empty). Temp files removed.

Undo everything in one go (from a root shell, while the key still works):

    ztr69cli set Device.ManagementServer.EnableCWMP=1 Device.Cellular.AccessPoint.2.Enable=1 Device.X_ZYXEL_Periodic_Online_FW_Upgrade.PeriodicCheckEnable=1 Device.X_ZYXEL_RemoteManagement.Service.5.Mode=
    : > /etc/dropbear/authorized_keys

Login: `ssh -i ~\.ssh\nr5307_ed25519 root@192.168.1.1`

## Persistent SSH (added 4 Dec 2026, 12:53–13:03)

Before: no ZyEE containers (`tmpSoftwaremoudle.json` saved as `zyee_tmpSoftwaremoudle_before.json`).

Added on the modem's flash (`/data/xdata`):
- `/xdata/startup.sh` – waits for dropbear, copies the SSH key and the saved host keys back, logs to `/tmp/startup.log`
- `/xdata/startup-trigger.sh` – tikketak's hook; starts startup.sh and makes the container exit
- `/xdata/authorized_keys` – the laptop public key
- `/xdata/hostkeys/` – the modem's SSH host keys, so the fingerprint stays the same
- ZyEE container `scripttrigger` (`Device.SoftwareModules.ExecEnv.1`, Enable=true) with
  `lxc.hook.pre-start = /xdata/startup-trigger.sh` in its lxc.conf

Tested with a real reboot: SSH came back by itself, same host key.

Note: do NOT run `zyeecmd stop scripttrigger` — it sets Enable=false and the hook no longer runs at boot.

Undo:

    zyeecmd del scripttrigger
    rm -r /xdata/startup.sh /xdata/startup-trigger.sh /xdata/authorized_keys /xdata/hostkeys

A full factory reset (pin hole, 10 s) also returns the modem to Odido defaults.

## Round 3 tests (4 Dec 2026)
- F-709 test: `/tmp/tagRestoreDefaultFlag` (RAM) did not exist before; set by an unauthenticated request, removed straight after with `rm -f /tmp/tagRestoreDefaultFlag`. No firmware upgrade in between.
- F-701 test: `Device.ManagementServer.PeriodicInformInterval` was 3600, set to 3601 by admin via the web catch-all, restored to 3600 via `ztr69cli set` (verified).
- Injection test: `Device.DNS.Diagnostics.NSLookupDiagnostics` before = HostName "", DNSServer "", Interface "", NumberOfRepetitions 0, Timeout 0, DiagnosticsState "None". Marker file `/tmp/inj_ok` (RAM) to be removed afterwards.
- Injection test restored: NSLookupDiagnostics HostName "" (via web PUT; ztr69cli refuses empty), NumberOfRepetitions 0, Timeout 0, DiagnosticsState None — verified with ztr69cli. No marker files left. zhttpd core dumps removed from /tmp/coredump.

## Band test (4 Dec 2026, step 2)
- `Device.Cellular.Interface.1.X_ZYXEL_PreferredBands` was `Auto` (modem mask = Zyxel list). Baseline speed and modem output in `artifacts/r4_bands/`.
- Undo: `ztr69cli set Device.Cellular.Interface.1.X_ZYXEL_PreferredBands=Auto`
- Band test reverted 4 Dec: PreferredBands back to `Auto`, modem mask verified identical to the original Zyxel list (AT+EPBSEH?).

## Round 6 verification (4 Dec 2026)
- UPnP before: no port mappings (no DNAT rules in NAT_PORT_MAPPING_UPNP_*). Test mapping TCP ext 45678 → 192.168.1.250:45678 (unused address), to be removed with DeletePortMapping; fallback `killall zupnp` (restarts and flushes UPnP chains).
- F-1705 test: Device.Routing.Router.1.IPv4Forwarding had 5 entries (1–3 system, 4 = 62.58.244.20, 5 = 10.204.49.172). Test adds entry 6 (192.0.2.0, TEST-NET) with a marker in DestSubnetMask; undo: `ztr69cli del Device.Routing.Router.1.IPv4Forwarding.6.` + `rm -f /tmp/r5` + delete any 192.0.2.0 route.
- F-1705 test done: marker created as root (confirmed); entry 6 deleted, marker removed, saved config back to 5 routes (verified).
- F-1704 test: Device.IP.Interface.1 (LAN) had 0 IPv6Address entries, IPv6Enable 0. Test adds IPv6Address.1 with a marker; undo: `ztr69cli del Device.IP.Interface.1.IPv6Address.1.` + `rm -f /tmp/r6`.
- F-1704 test done: marker created as root (confirmed); IPv6Address.1 deleted, marker removed, config clean (verified). UPnP test mapping was never created (AddPortMapping refused on cellular WAN), nothing to undo.

## AT FOTA verification (4 Dec 2026)
- Before: no /tmp/sysupgrade* files; misc BCAB block md5 and boot slot in `artifacts/r7_fota/baseline.txt`.
- Adds /web/static/fotatest.txt (tmpfs overlay, removed after). /tmp/sysupgrade.bin (text file) is deleted by sysupgrade itself on the failed tar check; otherwise `rm -f /tmp/sysupgrade.bin`. Test-mode image in /tmp/fwtest (removed after).
- atcid found stuck in a busy loop reading a closed TCP socket after the QFOTADL test (no new connections accepted). Restarted with `/etc/init.d/atcid restart` (procd service; returns it to boot state).
- AT FOTA test done: chain confirmed without flashing (text file rejected by sysupgrade's first check; dummy archive validated only in -T test mode). Cleaned: /tmp/fwtest, /tmp/sysupgrade.meta, /tmp/sysupgrade.bin, /web/static/fotatest.txt removed; misc BCAB md5 unchanged; slot b; no reboot.

## ZyEE test (F-2201), 4 Dec 2026
- Before: one ZyEE container `scripttrigger` (ExecEnv.1, Enable=true); dirs /misc/modsw/tr157du/zyee/scripttrigger and /var/lib/lxc/scripttrigger; startup file md5s and full config copy in `artifacts/r9_zyee/` (private: contains credentials).
- Test containers `probe1` and a marker name will be removed via ZYEEACT DEL with the exact name, or `zyeecmd del <name>` + removing their dirs; never DEL with `../`; never touch `scripttrigger`.
- probe1 created and deleted via ZYEEACT (verified clean). Marker test name `$(touch${IFS}zyR9)`: cleanup ONLY by SSH: `rm -rf '/misc/modsw/tr157du/zyee/$(touch${IFS}zyR9)' '/var/lib/lxc/$(touch${IFS}zyR9)'`, delete its ExecEnv entry (not ExecEnv.1), remove the zyR9 marker file. Never ZYEEACT DEL with this name (would expand to rm -rf …/zyee/).
- ZyEE marker test done: `/zyR9` created by root (confirmed). Cleanup without `zyeecmd del` (would expand to rm -rf …/zyee/): literal dirs removed with single quotes, `ztr69cli del Device.SoftwareModules.ExecEnv.2.`, /zyR9 removed. Verified: only ExecEnv `scripttrigger` (Enable=1), startup file md5s unchanged, saved config contains no test name, internet OK.
- F-1604 test: PeriodicInformInterval 3600 → 3601 as uid nobody via ztr69cli, restored to 3600 (verify as root).
- atcid restarted after cross-protocol test (hang, F-1904).
- F-1206 test: AT+QXQCN=0AAAA…(120),1 — command truncated before the sysfs redirect (no tx-power write); expect atcid crash + procd respawn.
- Round 10 tests done: UPnP subscriptions expire after 60 s (UNSUBSCRIBE returned 412); upload temp file auto-deleted; PeriodicInformInterval restored to 3600; atcid restarted after HTTP-hang test; QXQCN crash → procd respawned atcid, tx power unchanged (0 0), core removed.
- F-2204 test: invalid 47-byte upload as admin → ZCFG_INVALID_IMAGE; leftover /tmp/file_AMaMha removed. ROM-D test: /xnvfile/romd absent before; undo with ROMD?action=clean / rm /xnvfile/romd.
- ROM-D test done: save created /xnvfile/romd (173,781 bytes), removed with ROMD?action=clean (verified absent).
