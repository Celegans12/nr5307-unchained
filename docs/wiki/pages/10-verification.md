# Verification on the device (round 3)

Tests run on the owner's own unit from the LAN (laptop on main Wi-Fi), 4 Dec 2026. Raw outputs (with identifiers)
stay in `artifacts/r3_verify/` (private). Each state-changing test is recorded in BASELINE with its undo first.

| Test | Method | Result | Finding |
|---|---|---|---|
| Unauthenticated info pages | `curl -k` without cookie to 10 paths | IMEI, cell ID/TAC/PCI, firmware, flags, generic default pw "1234" returned; DAL 401 | F-901 |
| `/DevInfo_Get`, `/deviceInfo.page` | unauthenticated GET | zhttpd SIGSEGV + core dump, restarted after 2–4 s (repeatable) | F-902 |
| Listening ports | `netstat -tulnp` via SSH | see F-905 | F-905 |
| Firewall | `iptables -S` via SSH | LAN-only services; WAN only 443 from Odido mgmt nets | F-904 |
| atcid TCP 17171 | raw TCP from laptop, `AT`, `ATI` | `OK`, `Quectel RG620T-EU Revision:QuectelT830R03A01` — no authentication | F-903 |

Crash analysis: `artifacts/r3_verify/crash.py` reads PC/LR from the cores. `/DevInfo_Get` crash: PC in
`libjson-c.so.5.1.0+0x7304`, LR `zhttpd+0x296f4` (`FUN_001294ac`, looks up LAN interface objects and compares
`IPAddress`); the other crash: PC `libclinkc.so+0x1a4ac`. Likely a NULL-pointer dereference (DoS only) — guess.
| `/tagRestoreDefaultFlag` | unauthenticated GET, then check `/tmp` via SSH, then `rm` | flag file created with content `true`; removed | F-906 |
| Admin reads supervisor object | logged in as admin (medium); GET catch-all `?oid=RDM_OID_MGMT_SRV` | ACS password + connection-request password returned in plain text | F-907 |
| Admin writes supervisor object | PUT catch-all with `iid` and sessionkey, PeriodicInformInterval 3600→3601 | value changed (ztr69cli confirms); restored to 3600 via SSH | F-908 |
| Crash on write | same PUT | zhttpd SIGSEGV after the write; sessions lost | F-909 |
| Command injection via DNS diagnostic | admin PUT HostName `example.com;touch /tmp/inj_ok`, DiagnosticsState Requested | command logged with the injected text, but marker not created → no shell; not exploitable this way | F-910 |
| Crash on write (again) | same | zhttpd SIGSEGV; sessions lost | F-911 |

## Round 6 (verification of round-5 findings)
| Test | Method | Result | Finding |
|---|---|---|---|
| Processes, sockets, flags | SSH read-only | see F-1801 | F-1801 |
| Secure boot fuse | `AT+QSECBOOT="status"` (read-only handler) | 0 = disabled | F-1802 |
| AT handlers | test/read forms only on 17171 | QXQCN, QFOTADL/QFOTAUPG, QBOOTCTRL present | F-1803 |
| UPnP add mapping | SOAP AddPortMapping to unused LAN IP | dropped; WAN type check fails on cellular | F-1804 |
| Static route injection | ztr69cli add IPv4Forwarding, marker in DestSubnetMask | `/tmp/r5` created by root; restored | F-1805 |
| IPv6 address injection | ztr69cli add IPv6Address on LAN, marker in IPAddress | `/tmp/r6` created by root; restored | F-1806 |

## Round 7 — AT firmware route (non-destructive)
| Step | Method | Result | Finding |
|---|---|---|---|
| Download | unauthenticated `AT+QFOTADL="http://192.168.1.1/static/fotatest.txt"` (harmless text file hosted on the modem's own web root) | OK; file in `/tmp/sysupgrade.bin` | F-1901 |
| Install trigger | unauthenticated `AT+QFOTAUPG` in the same TCP session | OK; atcid ran sysupgrade, which rejected the non-archive and deleted it | F-1902 |
| Acceptance of unsigned image | `sysupgrade -T -v` (test mode, no flash) on a self-made tar.gz with only `vendor_info` + README | exit 0 = accepted | F-1903 |
| Side effect found | strace on atcid | busy loop on closed socket, no new connections; restarted | F-1904 |
Flash and boot slot unchanged (misc BCAB md5 identical before/after), no reboot. All test files removed.

## Round 9 — ZyEE (F-2201)
| Step | Method | Result | Finding |
|---|---|---|---|
| Plain name | admin GET `ZYEEACT?action=NEW?name=probe1`, then `DEL` | esmd ran `zyeecmd new/del probe1` as root; container created and removed | F-2701 |
| Encoded payload | `encodeURIComponent('$(touch${IFS}zyR9)')` | handler does not URL-decode → literal `%24(...)`, no execution | F-2701 |
| Raw payload | `name=$(touch$IFS$1zyR9)` | `/zyR9` created by root | F-2701 |
| Cleanup | literal dirs removed by hand, `ztr69cli del ExecEnv.2.`; never `zyeecmd del` | only `scripttrigger` remains, checksums unchanged | F-2702 |

## Round 10
| Test | Method | Result | Finding |
|---|---|---|---|
| UPnP description | unauth GET `:38400/description.xml` | real serial number (hash match) | F-2801 |
| UPnP SUBSCRIBE | callback to unused LAN IP and to 192.0.2.1 | 200 OK; router opened TCP to both (WAN for the external one) | F-2802 |
| Pre-auth upload | slow unauth multipart POST, /tmp listing mid-upload | `/tmp/file_*` 1,026 bytes written before 401, deleted after | F-2803 |
| zcfg as non-root | `start-stop-daemon -c 65534:65534` running `ztr69cli get/set` | read and write succeed as nobody; restored | F-2804 |
| AT via HTTP POST | raw HTTP request with `ATI` body | no output; atcid hangs (busy loop); restarted | F-2805 |
| AT QXQCN overflow | `AT+QXQCN=0<120 A>,1` (redirect truncated away) | atcid SIGBUS, PC/LR = 0x4141…; respawned; TX power unchanged | F-2806 |
| Admin firmware upload | admin POST of a 47-byte text file to `/cgi-bin/Firmware_Upgrade` | `ZCFG_INVALID_IMAGE` (handler reached, content check); temp file left in /tmp, removed | F-2807 |
| Admin ROM-D save | admin POST `ROMD?action=save`, then `action=clean` | `/xnvfile/romd` 173,781 bytes created, then removed | F-2808 |
