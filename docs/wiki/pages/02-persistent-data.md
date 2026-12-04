# What /data holds and what it reveals (Q-003)

Analysed offline on 4 Dec 2026 from `flash_dump_20261204\mmcblk0_full.bin` (GPT partition 43 `user_data`, LBA
1464384–7634879, ext4, mounted at `/data`). Small ext4 partitions nvcfg (p3), nvdata (p4), protect1/2 (p5/p6) and
mcf1/mcf2 a/b (p7–p10) were checked as well.

Method: partitions copied out with `dd` (source read-only), journal replayed on a **copy** with `e2fsck -fy`, files
dumped with `debugfs`. Private extracted trees, listings and merged logs: `artifacts\r2_data\` (contains identifiers,
keep out of the wiki). Labels: **[C]** confirmed, **[L]** likely, **[G]** guess. No values of identifiers, IPs,
passwords or keys are copied here.

---

## 1. Tree overview

`/data` is a 3.0 GB ext4 partition; about 50 MB is in use (178 files). On the running system `/xdata`, `/xlog` and
`/xnvfile` are symlinks to `/data/xdata` etc. (`/etc/init.d/0mount_all`). [C]

| Path | Size | What it is |
|---|---|---|
| `xlog/` | 46 MB, 122 files | Logs. 118 hourly `log.<index>.<YYYYmmddHHMMSS>.tar.gz` (43 MB), `NVLOG/system.log` (113 KB), `pwrmonitor.txt` (2.7 MB), `system.log` (18 KB), `config.cfg` (index counter) |
| `xdata/` | 0.5 MB, 16 files | Live config `zcfg_config.json` + `.bak`, TR-098/TR-181 name maps, `ztr69_*.dat`, web-server cert/key `CA/newreq.*`, empty `SMS/Inbox/`, empty `phonebook.txt`, ZyEE container list, factory Wi-Fi test files |
| `xnvfile/` | 1 MB, 9 files | `.xmrd` (manufacturing record, 1 MiB) and `.cert/` (four RSA-4096 public keys + signatures) |
| `log/aee_exp/` | 2.4 MB | One MediaTek AEE kernel-exception database (`db.fatal.00.KE`) |
| `mdlog/` | <1 KB | Modem logger config and FIFOs (logging not active) |
| `reboot_info.json` | 79 B | Cause and firmware of the last zcmd-initiated reboot |
| `pubKey.pem` | link | Symlink to `/rom/etc/pubKey.pem` (firmware signing key used by `zcmdReqFirmwareUpgrade`) |
| `lbs/`, `debuglog/`, `ccci_cfg/` | empty | — |

No ROM-D file exists (`/xnvfile/romd` absent; `ManagementServer.X_ZYXEL_ROMD_Action = 0`), so a factory reset
falls back to `sysconfig.tar.gz` + Odido's `rom_convert`. [C]

### Other small partitions
| Partition | Content |
|---|---|
| nvcfg (p3) | One 448 KB file `e2p` (Wi-Fi/RF EEPROM image), written at factory [L] |
| nvdata (p4) | MediaTek modem NVRAM (`md/NVRAM/...`, 416 entries), `md/SWCHANGE.TXT`, `md/nv_boot_trace` [C] |
| protect1/2 (p5/p6) | Modem protected NVRAM (`md/` calibration/IMEI-class items, mirrored A/B) [C] |
| mcf1_a/b, mcf2_a/b (p7–p10) | Modem configuration files shipped with the firmware image (mcf1 created 30 Apr 2025 = b17 build date, mcf2 created 20 Feb 2024) [C] |

## 2. What each file is

### xlog: three logging mechanisms [C]
1. **Hourly archives** — cron runs `/usr/bin/logbackup.sh` at hh:50: it tars every `/var/log/*.log` (RAM) into
   `/xlog/log.<index>.<time>.tar.gz`, then empties the RAM logs (except `syslog.log` and `security.log`). When the
   archives exceed 51,200 KB they are deleted oldest-first down to 40,960 KB (`logsize.sh`), logged as
   "bigger than 51200k, delete log now" in `xlog/system.log`. With ~370 KB per hour this keeps **≈118 hours
   (5 days)**: here 29 Nov 14:50 → 4 Dec 11:50 2026, indexes 5828–5945, none missing.
   Each archive holds: `all.log` (full syslog incl. kernel), `cm.log` (connection manager, status dump every few
   seconds), `mmm.log` (modem manager), `SystemDebug.log` (snapshot: versions, manufacture info, routes, iptables,
   processes, Wi-Fi), `security.log` (firewall "attack" alerts), `syslog.log` (GUI log), `hostapd.log`, and empty
   `fota.log`, `wan.log`, `zcfg_boot.log`, `dns_watchdog.log`, `wpa_supplicant.log`.
2. **`config.cfg`** — `index,<n>`, incremented by every backup, never reset. It equals hours powered-on since the
   log area was created: index 0001 = 9 Apr 2025, 5945 on 4 Dec 2026. The same index is stamped into every NVLOG
   line, which makes NVLOG lines datable to the hour. [C]
3. **`NVLOG/system.log`** — written by `/sbin/nvlog.sh` (`[MM/DD hh:mm:ss] level Tag: (index)message`, **no year**).
   Persistent, never rotated: 1,167 lines from 9 Apr 2025 to 4 Dec 2026. Only two producers wrote here: the cellular
   module (APN connect/disconnect with band, IPv4 address, gateway and DNS) and `PeriodicFirmwareUpdate` failures.
4. **`pwrmonitor.txt`** — `pwrmonitor_guishow` every 5 min: `date, input mV, power mW, current mA`. 71,324 samples
   from 9 Apr 2025, full dates, never rotated. Average 14.84 V, 7.6 W, 0.51 A; peak 19.95 W. It is the best record
   of when the unit was powered. [C]

### xdata
- `zcfg_config.json` (175 KB) — live TR-181 config; `.bak` is only the previous save (same day). Diff between them:
  DDNS fields and SSH service mode, i.e. the owner's root session. [C]
- `zcfg_tr98_map.json`, `zcfg_tr181_map.json` — object-ID name maps, deleted after every upgrade (`/etc/init.d/1restore`). [C]
- `ztr69_status.dat` (400 B) — byte 0 = 1, then the ACS URL (with the `rid=` subscriber ID) at offset 8. Likely
  the "bootstrap done for this URL" record; if the URL changes, ztr69 sends BOOTSTRAP again. [L]
- `ztr69_transfer.dat` (152 B, all zero) — **no pending or unfinished TransferComplete**. `ztr69_download.dat` /
  `ztr69_upload.dat` do not exist — **no pending downloads**. [C]
- `ztr69_waninfo.dat` — last WAN IPv4 address reported to the ACS (customer IP). [C]
- `ztr69_deviceinfo.dat` — fixed text `Primary_Second_Third` padded to 257 B (no identifiers). [C]
- `ztr69_m_changedustate.dat` — empty (no pending container operations). [C]
- `CA/newreq.key`, `CA/newreq.crt` — the web GUI's self-signed certificate and **private key**
  (CN `ZYXELcert`, generated on a boot stamped 7 May 2024, valid 30 years). Per unit, not secret-derived. [C]
- `SMS/Inbox/` — empty; SMS are stored one file per message here and deleted with `/usr/sbin/smscmd del`;
  `SMS/sms_new` is the new-message flag (`libzcfg_fe_dal` `zcfgFeDalCellWanSms*`, zhttpd). Directory mtimes
  unchanged since 7 May 2024 → **no SMS has been received or stored on this unit since then.** [C]
- `phonebook.txt` — empty `{"PhoneBook":[]}`. [C]
- `manual_hostapd.sh`, `hostapd-ra0.conf`, `hostapd-rai0.conf` (mtime 2010) — **factory test leftovers**
  ("For C2 test, please remove conf", SSID `AP_host_2G`, a static test passphrase). Not used at runtime. [C]
- `misc/modsw/tr157du/zyee/tmpSoftwaremoudle.json` — ZyEE container list; 0 containers at dump time. [C]

### xnvfile
- `.xmrd` (1 MiB): only the window 0xFE00–0x18FFF (0x9200 bytes) is used, read through `/tmp/.xinfo` by
  `zyUtilGetMrdInfo` (`libzyutil.so.c`). If blank, a built-in default MRD is used. Layout (field names only): [C]

  | MRD offset | Field |
  |---|---|
  | 0x000 | vendor name (32) |
  | 0x020 | product name (32) |
  | 0x040 | model/system ID (32) |
  | 0x060 | serial number (≤18) |
  | 0x072 | base MAC (6), then MAC count, country code, boot/debug flags, feature bits |
  | 0x0C7 | hardware version (`A0A`) |
  | 0x200 | MRD certificate (8 KB) — **empty** |
  | 0x2200 | MRD private key (8 KB) — **empty** |
  | 0x4200 | master (supervisor) password, `__encrypted__` + base64 AES-256-CBC |
  | 0x4280 + n·0x80 | Wi-Fi passwords, same format (one present) |
  | 0x4480 + n·0x80 | account (admin) passwords, same format (one present) |
  | 0x5200 | PEM X.509 certificate: ECDSA P-256 device cert issued by Zyxel "Cloud" CA, valid 17 Feb 2025 – 15 Feb 2035 |
  | 0x7200 | private key of the 0x5200 cert (EC P-256), stored as `_encrypt_` + Base64 (zcmd static-key scheme) — §8, F-3204 [C] |

  The MRD exists **only here** — no copy elsewhere on the eMMC (searched the whole image). Losing `/data` loses the
  serial, MACs and default passwords. [C for "no plain copy"; L for the consequence]
- `.cert/{ext,fota,fw,misc}.pem` + `.sign` — RSA-4096 public keys with 512-byte signatures, byte-identical to
  `/usr/.cert/` in the firmware; copied by `ckc -i` (`/etc/init.d/ckcinit.sh`, package `cert_keychain`). Not
  unit-specific. `fw.pem` is **not** the same key as `/etc/pubKey.pem`. [C]

### Other
- `reboot_info.json` — `{"Cause":"LocalFactoryReset","LastFirmwareVersion":"V1.00(ACJG.0)NR53_b9D0806"}`, written by
  `ZcfgBeWriteRebootInfo` (zcmd) when zcmd itself reboots the box. Never rewritten since → all later boots were
  power cycles, a crash or upgrades. [C file, L interpretation]
- `log/aee_exp/db.fatal.00.KE` — kernel exception "KE at vchan_tx_submit+0x50/0x84" (DMA virtual-channel driver),
  Mon 12 Jan 2026 23:27:32 CET. The `.dbg` is MediaTek's obfuscated AEE format (needs `aee_extract`). [C]
- `mdlog/` — modem logger config; autostart file empty, i.e. modem logging off. [C]

## 3. Reconstructed device history

Timestamps before NTP sync are unreliable: OpenWrt `sysfixtime` sets the clock at boot to the newest file time in
`/etc` and `/data` (`/etc/init.d/sysfixtime`, "OPAL" change). Dates marked † are such clock values; real dates come
from `pwrmonitor.txt`, NVLOG (DST switch seen on 25 Oct 2026, so CET/CEST is synced) and certificate issue dates.

| When | Event | Evidence | Conf. |
|---|---|---|---|
| "17 Apr 2023"† | First boot of `/data` in production: MRD, `.cert`, `e2p`, log dirs created; modem calibrated with modem fw P29 | file times p43/p3/p5, `MC04_010` | C (date †) |
| "7 May 2024"† | Web certificate generated; **local factory reset** while running **b9D0806**; SMS/CA dirs (re)created | `reboot_info.json`, `CA/newreq.crt` | C |
| 17 Feb 2025 | Zyxel Cloud device certificate issued (stored in MRD) | MRD 0x5200 notBefore | C (issue date); when written: G |
| 9 Apr 2025 20:27 | **First use in the field**: first log backup (index 0001), first power sample, cellular attach on B3 with internet + management APN | NVLOG, pwrmonitor | C |
| 10 Apr 2025 | Two restarts (10:27, 15:29); first nightly FOTA failure | NVLOG | C |
| 11 Apr 2025 12:26 | **Firmware upgrade incl. modem OTA P31 → P47** (modem build 2024-07-09) — not b17, which was built 30 Apr 2025; AP version unknown | `nvdata/md/SWCHANGE.TXT`, 155 NVRAM files rewritten 12:26 | C (modem); AP version: G |
| 11 Apr → 4 Nov 2025 | Powered off (207 days) | pwrmonitor gap | C |
| 4 Nov 2025 – 4 Feb 2026 | In daily use: one reconnect per day at a constant time (network session timeout), reboots 18 Nov 19:28 and 12 Jan 23:28 (3 Dec 10:24 was a 6-min outage of both APNs, **not** a reboot: KE uptime, §8) | NVLOG, AEE | C |
| 12 Jan 2026 23:27 | **Kernel crash** (KE in `vchan_tx_submit`), automatic reboot 23:28 | `log/aee_exp`, NVLOG | C |
| Nov 2025 – Feb 2026 | Nightly FOTA failing on 16 nights ("Curl Download File Failed / Invalid Server Response Code / Firmware Upgrade: Fail(0)") | NVLOG | C |
| 4 Feb 2026 16:39 | Both APNs drop and never come back (SIM/contract ended?) | NVLOG | C (event), G (reason) |
| 10 Feb 2026 ≈20:10 | **Re-flash via zyMultiboot (LAN)**: boot into new image, `.upgraded_halt` removed, box halts with "upgrade success — please reboot", then unplugged. Most likely the install of **b17D0430** | deleted entry `/xnvfile/.upgraded_halt`, `/xnvfile` mtime 20:12, power log stops 20:10, `mcf1_b` mount count 9 = exactly the boots from here on | L |
| 10 Feb → 9 Jul 2026 | Powered off (149 days) | pwrmonitor gap | C |
| 9 Jul 2026 – 4 Dec 2026 | In use again (new user/SIM [G]); boots 9 Jul, 10 Aug, 17 Aug, 13 Oct, 25 Nov, 26 Nov, 27 Nov 02:51 and 03:05 | NVLOG, pwrmonitor boot markers | C |
| 27 Nov 2026 03:00 | Last boot before the dump (kernel uptime 211,636 s on 29 Nov 13:50; config `UpTime` 639,844 s at 4 Dec 12:47); 80 modem-NVRAM files rewritten at this boot | all.log, nvdata | C |
| 29 Nov – 4 Dec 2026 | Hourly TR-069 informs, nightly FOTA check OK (`LastFWUpdateStatus 10`, no new firmware) | hourly archives | C |
| 4 Dec 2026 ≈12:45 | Owner's root session in progress (DDNS, SSH LAN_ONLY, LAN DNS static) — dump taken here | `.bak` diff | C |

Firmware sequence (revised in §8.4): **b9D0806 → b17-family build with modem P47 (11 Apr 2025; b17's kernel was
running by 18 Nov 2025) → b17D0430 (by 10 Feb 2026 at the latest)**. A "b7" or
"b11" string does not occur anywhere in `/data`, nvdata or protect. Deleted directory entries `/data/sysupgrade.tgz` and
`/xdata/firmware_upgrade` show that at least one sysupgrade-path upgrade (FOTA/TR-069/GUI, via `1restore`) also
happened on this `/data`. [C]

Other observations:
- Daily reconnect: exactly 24 h in Nov 2025–Feb 2026; from Jul 2026 it moves 10 min earlier each day (and 25 min/day
  late Oct 2026). The timing follows the last connect, not a firmware timer → supports F-046. [C]
- 13 Nov 2026 and similar: management APN (APN-2) reconnects separately from internet APN. [C]
- Bands seen in NVLOG: only LTE B3 and B7 at attach. [C]

## 4. What Odido did to this unit via TR-069

Only the last 5 days of TR-069 traffic survive (hourly archives). In that window: [C]
- **123 sessions, one per hour at hh:47:20** (Inform with PERIODIC; one extra after a WAN IP change).
- In every session the ACS sent exactly **one GetParameterValues**: WAN IP connection status (TR-098
  `WANDevice.1.WANConnectionDevice.1.WANIPConnection.*`) and **Wi-Fi config/stats including associated
  devices**. No SetParameterValues, Download, Reboot, FactoryReset, AddObject or ChangeDUState in the window.
- Session cookie `AX_MONITOR_COOKIE` → the ACS is an Axiros product (AXESS/AXTRACT). [L]

Settings that only the ACS can have set (not in `sysconfig.tar.gz` defaults, not in Odido's `rom_convert`):
- `PeriodicInformInterval` 86400 → **3600** and `PeriodicInformTime` → `1989-09-29T02:47:20Z` (the hh:47:20 phase). [C]
- `ManagementServer.ParameterKey = "AXTRACT PII"` — the tag of the last SetParameterValues: an Axiros AXTRACT
  job that set the Periodic Inform Interval for hourly monitoring. [L]
- Connection-request username/password differ from the defaults and are not in `rom_convert`. [G: ACS-set]

No evidence of an ACS-pushed firmware download (empty `ztr69_transfer.dat`, no `ztr69_download.dat`). [C for now;
older history rotated away]

Nightly FOTA (Zyxel) ran at a fixed per-unit time (02:13 in 2025–26 NVLOG, 01:13 in the Nov–Dec 2026 logs) and
reported "Get CPE IMEI info Success" before contacting the server, i.e. the IMEI is part of the request. [L]

## 5. Privacy: personal data the router keeps on flash

| Data | Where | How far back |
|---|---|---|
| **Every DNS query of every LAN client** (name, client LAN IP, answer) — dnsmasq runs with `-q` (`/etc/init.d/dnsmasq.sh`), ~245,000 lines in 5 days | `xlog/log.*.tar.gz` → `all.log` | ≈5 days, rolling |
| DHCP leases with client MAC addresses and host names | `all.log`, `syslog.log` | 5 days |
| Wi-Fi associations (client MACs, auth type) | `hostapd.log` | 5 days |
| Serving cell ID, TAC, PCI, RAT (approximate location) | `syslog.log`, `cm.log`, `mmm.log` | 5 days |
| WAN/CGNAT IPv4 addresses, gateways, DNS of every connection | `NVLOG/system.log` | **since Apr 2025, both users** |
| Power-on history every 5 minutes | `pwrmonitor.txt` | **since Apr 2025** |
| Remote IPs of blocked scans/floods | `security.log` | 5 days |
| ACS URL with subscriber ID (`rid=`, IMSI per F-053), last WAN IP | `ztr69_status.dat`, `ztr69_waninfo.dat` | current |
| Serial, MACs, encrypted default passwords, cloud cert | `.xmrd`; also printed in each `SystemDebug.log` | permanent |
| `cm.log` status dump incl. an `authPassword` field (empty on this unit) | hourly archives | 5 days |

Not stored: SMS (none), phonebook (empty), call lists, browsing content. A factory reset (button or GUI) does **not**
clear `xlog/` (NVLOG, power log, DNS logs) or `xnvfile/`; only `zcfg_*`, `ztr69_*` and (GUI path) `SMS/`
(`/etc/init.d/zcmd.sh`, `zcmdReqRestoreDefault`). So the previous user's connection history (Apr 2025–Feb 2026)
is still on this second-hand unit. [C]

Note for F-047: `cm.log` is not RAM-only; `logbackup.sh` copies it to flash every hour. [C]

## 6. Is the dump of the rw partitions consistent?

Yes, with the usual caveats of an image taken while mounted. [C]
- `user_data`, nvdata, protect1/2, mcf2_a/b have `needs_recovery`; replaying the journal on a copy changed only
  free-block/inode counters (6 orphan inodes freed). Directory listings and file hashes (config, `.bak`, NVLOG,
  pwrmonitor, newest archive, `ztr69_status.dat`) are identical before and after replay. Both config JSONs parse,
  all 118 archives pass `gzip -t`, the power log ends cleanly at 12:45.
- `mcf1_a` has a corrupt journal superblock (copied once by `ab_image_sync` while mounted [L]); its files are the same
  as `mcf1_b`.
- The image reflects state **after** SSH LAN_ONLY, DDNS cleanup and static LAN DNS, but **before** TR-069, the
  management APN and periodic FOTA were disabled (`EnableCWMP=true`, AccessPoint 2 enabled in the dumped config)
  and before the ZyEE persistence hook. Device clock (12:45–12:47 last writes) and PC file times of the dump
  (11:20–11:23) differ, so use content, not times, to place the dump in the BASELINE sequence.

## 7. Open points
- Which AP firmware was installed on 11 Apr 2025, and confirm b17 arrived by multiboot on 10 Feb 2026 (would need
  the deleted log archives, which are overwritten).
- Decode the AEE `.dbg` (crash call stack).
- Purpose of MRD field 0x7200 and how the 2025 cloud certificate got into an MRD file stamped 2023†.

(All three answered in §8; the AP version on 11 Apr 2025 is narrowed down but still not proven.)

## 8. Open points resolved (round 11)

Offline, 4 Dec 2026. Work files: scratchpad `r11_forensics\` (`zc2.py` AEE decoder, `mrdkey.py` metadata-only MRD
check). Decoded AEE members contain MACs and modem NVRAM: keep them out of the wiki.

### 8.1 AEE database format (how it was decoded) [C]
`db.fatal.00.KE.dbg` is a **ZIP** (minizip in `libaed.so`, `aed_archive`/`put_in_archive` in `aee_aed`):
- The first local header and the central directory are XOR-ed with a 16-byte repeating key (other local headers
  are plain).
- Every member is **ZipCrypto**-encrypted (flag bit 0). Password = the 8-byte `.data` symbol `ae_db_xx_secret` in
  `libaed.so`, with a per-byte add/subtract applied in `zipOpenNewFileInZip3_64`. It is a firmware-wide constant.
- Member names are scrambled: `"APOSZexandtl" + name`, reversed, dealt into three strings (i mod 3) and
  concatenated.
- 51 members. 50 inflate with CRC OK. The first one is wrapped by the XOR layer, and the last one
  (`nvdata_md.tar`) is truncated.

### 8.2 The 12 Jan 2026 kernel exception [C]
- `__exp_main.txt`: KE at 23:27:32 CET. Current process `ifconfig` (child of a `sh`). PC `vchan_tx_submit+0x50`.
  Oops `Unable to handle kernel paging request at virtual address dead000000000108`, ESR 0x96000044
  (data abort, **write**, translation fault).
- Call chain: `ifconfig` → `read(/proc/net/dev)` → `dev_get_stats` → `ccmni_get_stats64` → `hw_nat`
  `ppe_get_dev_stats_handler`/`get_rxif_idx`. Here an IRQ arrives → softirq tasklet `vchan_complete` → UART DMA
  completion `__dma_tx_complete` → `serial8250_tx_dma` → `vchan_tx_submit` → `list_add_tail` onto a node whose
  pointer is **LIST_POISON1 (0xdead…100)**. A DMA descriptor was reused after `list_del`/free.
- Module: in-kernel 8250 UART driver and the MediaTek `mtk_uart_apdma` DMA engine (11300400.dma-controller).
  `ifconfig`/`hw_nat` was only the interrupted context.
- The ring buffer shows a cycle about every 60 s for days before the crash: `mtk_uart_apdma … skip free for
  NULL PTR issue` and `flush TX[306]: -110` (TX flush timeout). MediaTek's own workaround print shows this is a
  known race in its UART-DMA driver. **Driver software bug (race / use-after-list-del), not a hardware fault.** No
  user action involved.
- Security: it is a kernel memory-safety bug, but the trigger is UART console traffic racing with DMA completion.
  No network-reachable path is visible. Effect seen here: denial of service (panic → reboot). [L for "not remotely
  triggerable"]
- Side findings:
  - Printk uptime at the crash was about 4,766,335 s (55.2 days), so the box had run without a reboot since
    **18 Nov 2025 ≈19:28**. 3 Dec 2025 was not a reboot.
  - The DB keeps copies of modem NVRAM (`nvdata_md.tar`, `protect_s_md.tar`, `protect_f_md.tar`, IMEI-class
    data) in `/data/log/aee_exp`. The password is firmware-wide, and a factory reset does not clear the DB.

### 8.3 MRD 0x5200 / 0x7200 [C]
- No accessor in `libzyutil` (or any other b17 binary) reads past the account-password slots (0x4480 +
  n·0x80). The named accessors are `zyUtilIGetMrdCertificate` (0x200) and `zyUtilIGetMrdPrivateKey` (0x2200),
  8 KB each. 0x5200/0x7200 repeat that 8 KB cert + 8 KB key pattern for a second identity.
- The 0x7200 blob is `_encrypt_` + Base64 of 240 bytes. It decrypts with the zcmd `_encrypt_` static key
  (page 04 §1; padding valid) to a 228-byte `-----BEGIN EC PRIVATE KEY-----` P-256 key. Its public key **matches**
  the Zyxel-Cloud device certificate at 0x5200, which has no EKU. Only metadata was printed.
- Meaning: the unit's **Zyxel cloud device identity (certificate + private key)**. Anyone with a copy of `.xmrd`
  can impersonate the device to the Zyxel cloud, because the key is firmware-wide.
- The `.xmrd` mtime "17 Apr 2023" is a clock value without NTP. The certificate it holds is dated 17 Feb 2025,
  so the MRD was last written on or after that day. Likewise "7 May 2024" (`reboot_info`) equals b9's
  `SOURCE_DATE_EPOCH` (rootfs mtime 2024-05-07): the sysfixtime clock of a b9 boot, not a real date. [L]

### 8.4 Firmware history, revised
- **At the crash the running kernel was b17's**: `Linux version 5.4.238 … #0 SMP Tue Nov 19 06:26:17 2024` plus
  Quectel `V1.12 … P31 / BUILD_TIME 20240802`. This is byte-for-byte the string in `fw_diff\b17D0430` `boot`.
  b11 = Oct 2 2024, b9 = May 7 2024, b7 = Feb 27 2024. The modem is P47 in the DB. [C]
- 11 Apr 2025 ≈12:25: an image with **modem P47** was installed (SWCHANGE P31→P47, NVRAM rewrite 12:26, power log
  ends 12:25:00). Facts:
  - Before: P31, so b9 or b11. `reboot_info` names b9, and nothing mentions b11.
  - After: P47, which among the known releases is **only in b17**.
  - b17's own stamp is 30 Apr 2025, so a b17D0430 image cannot have been installed on 11 Apr (dates are
    NTP-synced, cellular attach).
  - FOTA failed on 10 and 11 Apr ("Invalid Server Response Code"), so the image did not come by Zyxel FOTA. It
    came by the sysupgrade path (deleted `/data/sysupgrade.tgz`, `/xdata/firmware_upgrade`): TR-069 Download or
    GUI.
  - Most likely: **an unreleased ACJG.1 pre-b17 build** (same Nov-2024 kernel and P47 modem). [L]
- b17D0430 itself arrived either at the 18 Nov 2025 soft reboot (no power gap, cause unknown) or on 10 Feb 2026
  through zyMultiboot. The 10 Feb reflash wrote both slots fresh (mcf1 mount count 9 = boots since then), so the
  box ran b17D0430 at least from then on. [G which of the two]
- Path: **b9D0806 → (11 Apr 2025) b17-family build with modem P47 → b17D0430 (by 10 Feb 2026 at the latest)**.
  This changes F-206: b17's kernel was already running on 12 Jan 2026.
