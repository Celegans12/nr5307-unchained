# 15 — TR-069 attack surface, connection requests, GNSS/AFC

Round 5 (2026-12-04). **Static analysis only** — no contact with the device, Odido's ACS, Zyxel or MediaTek.
Inputs: `decompiled/all/{libztr69.so,ztr69,libclinkc.so,zyeed,zyeecmd,mnld,AFC,lppe_service,log_controld,libql_atcmd.so}.c`,
`decompiled/{libzcfg_be.so,zcmd}.c`, `rootfs/etc/{Downloadlifemote.sh,init.d/*,MNL_Config.xml,afc/location.cfg,opkg.conf}`,
and the 4 Dec `/xdata` copy (`artifacts/r2_data/p43_user_data/`, read with key filters only — no secrets copied).
Addresses are Ghidra addresses in the named file. Labels: **[C]** confirmed (code/config), **[L]** likely, **[G]** guess.
Related: F-053, F-054, F-209/F-210, F-304, F-312, F-602, F-704, F-714, F-904, F-907/F-908.

## 1. Who talks to the ACS, and how is TLS set up

- `ztr69` is **always started** by `zcmd` (`zcmdActiveZtr69` @0x118098 in zcmd: `zos_formsys(1,"ztr69 &")`), whatever
  `EnableCWMP` says. `beTr69ConfigLoad` (libzcfg_be @0x187708) only (re)starts it or runs `ztr69cmd disable`. [C]
- HTTP/SOAP stack is CyberGarage **clinkc** (`cg_http_*`, `cg_xml_*`), XML via **expat** (`libexpat.so.1.8.10`,
  i.e. expat 2.5.x, which has the billion-laughs limits). [C]
- `cwmp_http_request_set_sslctx` (libztr69 @0x14288c) builds the clinkc SSL context: client cert
  `/var/cert/tr69_cert.crt`/`.key`; CA dir `/var/cert/ca/` and verify mode **only if** `gTR069CB[0x1173]`
  (= `X_ZYXEL_CheckCertificate`) is set; CN check only if `[0x1174]` (`CheckCertificateCN`) is also set. The verify
  callback `FUN_00140ab8` just returns its input. Both flags are **false** in this unit's config → `SSL_VERIFY_NONE`,
  no CA, no host-name check, for the ACS session **and** for file transfers (same function used by
  `cwmp_send_request` @0x12a508 and `cwmp_send_request_downup` @0x12aca4). [C]
- Download URLs are free-form: `http://` is accepted (clinkc plain socket), so downloads may have no TLS at all. [C]
- Consequence: anyone who can answer for `acs.indetel.net` on the management PDN (F-304) — a compromised ACS, an
  insider, DNS/route manipulation in that network — or anyone who can rewrite the ACS URL (LAN `admin` via F-908) gets
  everything in section 2. [C for the code, L for who can be on-path]

## 2. ACS-controlled paths, ranked (most dangerous first)

| # | Path | What happens | Signature / check | Label |
|---|---|---|---|---|
| 1 | **Download FileType `X ZYXEL Script`** | `cwmp_download_build` @0x1544d4 saves to `/tmp/script_downloaded`; `cwmp_sess_file_handler` @0x127574 runs `system("chmod +x …;cd /tmp;/tmp/script_downloaded")` **as root**. Gated only by `X_ZYXEL_FEATRUE_FLAG.DownloadScriptTR69` (`cwmp_rpc_handler_download` @0x1721f8), which is **true** on this unit (4 Dec config). | none | C |
| 2 | Download `1 Firmware Upgrade Image` | `/tmp/firmware.bin` → `cwmp_cm_fwupgrade` @0x17b140 → zcmd upgrade path; signature only checked if header flag 0x84 = 1 (F-602), no anti-rollback (F-605). Persistent. Optional `FactoryResetOnUpgrade` writes `/tmp/tagRestoreDefaultFlag`. | weak (F-602) | C |
| 3 | Download `3 Vendor Configuration File` | `/tmp/zcfg_config_tmp.json` → `cwmp_cm_restore` (full config replace: passwords, SSH, DNS, ACS URL). If the URL **ends in `romd`** → `cwmp_cm_romdupgrade` @0x17b0c0 replaces ROM-D, i.e. the factory defaults — survives a factory reset. | config crypto only (page 04) | C |
| 4 | SetParameterValues → root via existing shell sinks | (a) `X_ZYXEL_LifeMoteAgent` URL: `runlifemote` (libzcfg_be @0x1b6610) writes `LIFEMOTE_AGENT_URL=<url>` **unquoted** into `/tmp/Downloadlifemote.sh`, which does `curl --fail -k … > script; sh script` as root (F-312). (b) `Device.X_ZYXEL_EXT.DynamicDNS` `UpdateURL` → `beDynamicDnsStart` @0x13b860 cron-line injection (our root method, page 00 §5). (c) `DownloadScriptTR69` itself is a writable flag. | none / `-k` | C (a, flag), L (b via TR-069) |
| 5 | **ChangeDUState Install** (ZyEE) | `cwmp_timer_expire_changedustate` @0x1186b8 → `cwmp_prepare_changedustate_eecmd` @0x117978 pastes ACS URL, UUID, Username, Password into `zyeecmd notify … -m "install <URL> -uuid …"` and runs it with **`popen`** (`cwmp_zyeecmd_result_get` @0x116b04) — a `"` or `$(` in the URL is a root shell injection. Then `zyeed` (`FUN_00403314`) runs `curl '<URL>' -o /tmp/<name> … -u <user:pass>` via popen (single-quoted URL, **unquoted** credentials) and `opkg --nodeps install /tmp/<name>` on the **host** — local `.ipk` files are not covered by `opkg.conf`'s `check_signature` (that checks feed indexes). Needs an Execution Environment entry (`cwmp_eeRef_getname` @0x1155f8 fails with 0x233f if none; this unit has `ExecEnvNumberOfEntries=0`, and `zyeed` was not in the 30 Nov process list). Extends F-714. | none | L |
| 6 | Download `X ZYXEL Package` | Saved as `/tmp/3rd_party/<URL basename>` (`getFileNameIndex` @0x156f04 takes text after the last `/`, so no `../`); file handler counts `*.ipk` and sets `Install=true` on object 0x180 (package installer). | none | L |
| 7 | Upload | `1 Vendor Configuration File` → `/tmp/zcfg_config.json` sent to an ACS-chosen URL (contains all passwords, ACS login; format per page 04). `2 Vendor Log File N` → `/var/log/<VendorLogFile.N.Name>` (`cwmp_upload_build` @0x1558f4); if that Name is ACS-writable this is an arbitrary-file read. | — | C (config), G (log path) |
| 8 | Reboot / FactoryReset / ScheduleInform | Availability only; but **FactoryReset re-enables CWMP, the management APN and FOTA** (page 00 §7) and so undoes the owner's hardening. | — | C |

Not found: no path traversal through `TargetFileName` (parsed at `cwmp_rpc_parse_download` @0x15a4d0, stored at
+0x370, only echoed in queue reports; destinations are fixed). SOAP fields are copied with `strncpy` into
pre-zeroed fixed slots (0x20/0x40/0x100/0x400) — no overflow seen in the Download/ChangeDUState parsers; the
`strcpy` hits in the sink index (`cwmp_rpc_handler_download` local 262 ← 0x101 field) are bounded by that. clinkc
HTTP framing and the remaining 20+ RPC parsers were **not** audited. [L]

## 3. Connection request listener (TCP 7547 / UDP 7678)

- Started by `cwmp_httpserver_start` @0x141d58 on `X_ZYXEL_ConnectionRequestPort` (7547), bound to the CWMP
  interface/mark (`cwmp_get_ifname_mark`). [C]
- Firewall (`insertRuleCwmp`, libzcfg_be @0x1b9588) adds chain `INPUT_CWMP` (and `PR_CWMP`) **on the bound WAN
  interface only**: TCP SYN to 7547 rate-limited 1/s burst 2, UDP to 7678, optionally limited to source addresses.
  The bound interface is `Multi_WAN` → `IP.Interface.3` (management PDN, carrier-NAT address), so it is reachable from
  Odido's management network, **not** from the public Internet or the LAN. [C rules, L reachability]
- `cwmp_httpserver_recieved` @0x140ad0: GET only; URL path must equal the random path in `ConnectionRequestURL`;
  then **HTTP Digest** (realm `ZyXEL.com`, `cg_http_request_check_digest_auth`) — but only if both connection-request
  username and password are non-empty (they are on this unit, F-907); max 3 requests; effect is only an Inform to
  the configured ACS. It also `printf`s the connection-request user **and password** to stdout (console; not found in
  the retained logs). [C]
- UDP 7678 is for STUN-style UDP connection requests (`zstun`, only when `STUNEnable`, which is false). [L]
- **Now (EnableCWMP=0):** `cwmp_monitor_cwmp` @0x124368 keeps the daemon in state 1; `cwmp_running_disable`
  (`FUN_00140598`) deletes the three connections incl. the listener; F-904 measured an empty TR-069 chain. → closed. [L code, C firewall]

## 4. What still runs with EnableCWMP=0

- `ztr69` process: yes (always launched by zcmd), idle in `cwmp_monitor_cwmp`. [C launch, L idle]
- Pending work in `/xdata` (4 Dec listing): no `ztr69_download.dat` / `ztr69_upload.dat`; `ztr69_m_changedustate.dat`
  is 0 bytes; `ztr69_transfer.dat` (152 B) holds the last TransferComplete record. Nothing queued. [C]
- `beTr69ConfigLoad` still runs on config load (writes `/xdata/Tr69CheckFile.log` from `route`, not ACS-controlled). [C]
- LifeMote: `X_ZYXEL_LifeMoteAgent.State="False"`; ZyEE: no DU/EE; `S59zyee-init.sh` only copies container configs. [C]

## 5. GNSS (mnld, lppe_service) and AFC

- `mnld` and `lppe_service` are started at boot by procd (`S53mnld`, `S53lppe_service`), respawned, **as root**;
  both were in the 30 Nov process list. [C]
- Assistance data: `mnld` builds `https://qepodownload.mediatek.com/<file>?retryCount=N` (or `qgepodownload…`) in
  `FUN_0045b0bc`; files `QG_R.DAT`, `QGA.DAT`, `QBD2.DAT`, `EPO_*`, `MTKNAV.DAT`(+`.MD5`) written under `/etc/gnss/`.
  libcurl with `CURLOPT_SSL_VERIFYPEER=1`, `VERIFYHOST=1` (`FUN_0045a904` @0x45a904) and the system CA bundle →
  **TLS is verified**. URL carries no device identifier. [C] Downloads are tied to GNSS sessions; nothing on this
  firmware opens a session (no consumer of mnld's location found in Zyxel code), so downloads are probably rare or
  absent. [G] Data parsing (`mtk_agps_agent_qepo_*` in `libmnl_gnss.so`) not audited; risk is low because the
  source is authenticated. [L]
- Location exposure: `Device.FAP.GPS.*` exists in the data model (ACS-readable) but has **no back-end code**; config
  values are 0. No web page, REST object or Zyxel log reads mnld output; the only GNSS AT handler
  (`quectel_at_gnss_getCN_hdlr`, libql_atcmd) reports signal C/N0, not a position. `log_controld` can turn on mnld
  debug logs to `/data/vendor/log/gps/` if UCI `system.gps_start` is set (not set in firmware). [L]
- `lppe_service` is MediaTek's LPPe helper: it can run Wi-Fi scans (`ifconfig/iwpriv/iw … scan` via `system()`,
  fixed interface names) to answer **network-initiated** positioning (LPP/SUPL INIT). Whether Odido's network ever
  asks is unknown. [G]
- Whether the unit even has a GNSS antenna/front end is unknown. [G]
- AFC: TLS verified (`VERIFYPEER/VERIFYHOST=1`), reads only local `/etc/afc/location.cfg`, and is never started (F-808). [C]

## 6. Impact and fixes

Impact: with certificate checks off, the ACS channel is effectively **unauthenticated remote root** (paths 1–5),
persistent through firmware (2) and even through factory reset (3, ROM-D). Today this unit is protected only by
`EnableCWMP=0` plus the management APN being off; a factory reset or a LAN `admin` raw write (F-908) re-opens it.

Vendor/operator: set `X_ZYXEL_CheckCertificate`+`CN` true with a pinned CA; set `DownloadScriptTR69=false` by
default; always require the firmware signature (ignore header flag); sign configs/ROM-D, scripts and packages;
replace `popen`/`system` string building in `cwmp_prepare_changedustate_eecmd`, `zyeed` and `runlifemote` with
`execve` argument vectors and URL validation; remove `-k` from the LifeMote fetch and verify the script; drop the
connection-request password `printf`; restrict `INPUT_CWMP` to the ACS source nets; disable ZyEE if unused.
Owner: keep CWMP off and the management APN off; avoid factory reset (or re-apply page 09 after one); consider
setting `DownloadScriptTR69=false` (a device change — record it in `BASELINE_before_root.md` with its undo first).

## 7. Safe read-only checks (live device)

```
ps w | grep -E 'ztr69|zstun|zyeed|mnld|lppe|AFC|lifemote' | grep -v grep
netstat -lntup | grep -E ':7547|:7678|mnld|lppe'
iptables -S INPUT_CWMP; iptables -t nat -S PR_CWMP 2>/dev/null
ls -la /xdata/ztr69_* /tmp/script_downloaded /tmp/firmware.bin /tmp/3rd_party /tmp/Downloadlifemote.sh 2>&1
grep -oE '"(EnableCWMP|DownloadScriptTR69|X_ZYXEL_CheckCertificate|X_ZYXEL_CheckCertificateCN|STUNEnable)":[a-z]+' /xdata/zcfg_config.json
grep -o '"X_ZYXEL_LifeMoteAgent":{[^}]*}' /xdata/zcfg_config.json   # check output for URLs before pasting anywhere
ls -la /etc/gnss/ /data/vendor/log/gps/ 2>&1; cat /etc/gnss/chip.info 2>/dev/null
logread | grep -iE 'qepo|epo|mnld|lppe' | tail -20
uci -q get system.@system[0].gps_start; ls /misc/modsw/tr157du/zyee /var/lib/lxc 2>&1
```
Do not paste `zcfg_config.json` wholesale: it holds the ACS and connection-request credentials (F-907).

## Round 12 — what the shared ACS credentials enable (offline analysis)

2026-12-04. **Offline only**: no network host contacted, no SSH to the modem, no credential, hash, IMSI, serial, MAC
or address written here. Inputs: `decompiled/all/{libztr69.so,libclinkc.so}.c`, `decompiled/{libzcfg_be.so,zcmd}.c`,
`firmware_fs/rootfs/{etc/rom_convert,etc/sysconfig.tar.gz,lib/libzcfg_fe_tr98.so,lib/libztr69.so}`, the 4 Dec
`/xdata` copy and `xlog_merged/{all,SystemDebug}.log` (29 Nov – 4 Dec) in `artifacts/r2_data`, and the defaults of
b7/b9/b11/b17 (`~/fwx`). Secret comparisons were done in memory (decrypting `_encrypt_` fields with the page 04
method) and only lengths, character classes and booleans were printed. Labels: **[C]** confirmed, **[L]** likely,
**[G]** guess. Addresses are Ghidra addresses in the named file.

### 12.1 How the ACS identifies a device (Q1)

| Element | What it is | Secret? | Label |
|---|---|---|---|
| HTTP auth to the ACS | `ManagementServer.Username/Password`: 15 + 15 characters (mixed-case alphanumeric), **byte-identical to the plain text in `rom_convert` and to the b11/b17 defaults** (b7/b9 had a different 5-character user). `authType`/`realm` empty; the scheme is whatever the ACS asks for (page 19 §1). | shared by every unit | C |
| Client certificate | `cwmp_http_request_set_sslctx` @0x14288c always names `/var/cert/tr69_cert.{crt,key}`, but those are only symlinks created by `beTr69ConfigLoad` @0x187708 / `beCertForTr69` when `X_ZYXEL_Certificate` names an entry in the certificate store. This unit: `X_ZYXEL_Certificate="0"`, `Security.CertificateNumberOfEntries=0` → **no client certificate**. | none | C (config+code) |
| DeviceId | `cwmp_rpc_elem_inform_create` @0x169168 copies Manufacturer, OUI (6 chars), ProductClass and SerialNumber from the DeviceInfo object; `FUN_00148130` @0x148130 builds the XML. Serial = the 13-character MRD serial. | claimed, not proven | C |
| `rid=` in the URL | `{IMSI}` substituted into `https://acs…:7548/rid={IMSI}` (15 digits). | claimed | C |
| Cookie | `AX_MONITOR_COOKIE` = UUID **issued by the ACS**. `cwmp_rpc_build` replays the previous session's cookie with the next Inform ("NoPrvSpRsp, set old session cookie"): 68 values seen once, 55 twice, one value in 23 sessions over 5 days. A device without a cookie (new or reset) is accepted, so it is not an authenticator. | ACS-side state only | C (CPE), G (ACS use) |
| Network position | Inform goes out bound to the management APN interface (`cwmp_get_ifname_mark` @0x192d68 → SO_BINDTODEVICE + SO_MARK), so Odido's core sees the SIM's management-APN address. Whether the ACS checks that address (or the RADIUS/PCRF IMSI behind it) against `rid=`/serial is not visible from the CPE. | possible operator-side binding | G |

**Verdict Q1:** in the CPE→ACS direction there is **no per-device secret**. Every unit authenticates with the same
username/password; identity is only *claimed* (OUI + serial in DeviceId, IMSI in the URL). The only thing that could
tie a session to a physical SIM is the source address on the management APN, and only if Axiros/Odido check it. [C for
the CPE side, G for the ACS side]

Guessability (structure only):
- **Serial**: 13 characters, letter + 3 digits + letter + 8 digits. `checkSerialNumberMatch` @0x1583d4 (zcmd) reads
  digits 1–2 as the production year and 5–6 as the week, so the last 6 digits are a per-batch sequence. For one model
  the space is ≈ (years × 52 weeks × 10⁶), sequential within a batch, printed on the label/box, and sent in every
  Inform. Enumerable. [C format, L sequential]
- **IMSI**: 15 digits = Dutch MCC + Odido's MNC + 10-digit MSIN. Not on the label, but readable by anyone holding the
  SIM (AT command), by LAN admin (ACS URL, F-907) and in every Inform URL; Klik&Klaar SIMs are probably allocated in
  contiguous MSIN ranges. [C structure, G allocation]

### 12.2 What a fake CPE with the shared login could receive (Q2)

What the logs show Odido's ACS sending (123 sessions, 29 Nov – 4 Dec): only `InformResponse` and exactly one
`GetParameterValues` per session (WAN IP connection + WLAN stats/associated devices); `methodName` counts: 246
InformResponse, 321 GetParameterValues, nothing else; no `BOOTSTRAP` event, SPV, Download or Upload retained. [C]

ACS-set state visible in the config (so pushed earlier, most likely at bootstrap): `PeriodicInformInterval/Time`,
`ParameterKey "AXTRACT PII"` (page 02 §4) and the **connection-request credentials**:
- `ConnectionRequestUsername` 12 and `ConnectionRequestPassword` 12 characters, both mixed-case alphanumeric (not
  hex). [C]
- Empty in the defaults of **all four** firmware versions and absent from `rom_convert` → set by the ACS. [C]
- Not equal to, not containing and not a prefix of: serial, IMSI, the unit's own-OUI MACs (3 found), any 6-character
  slice of these, or md5/sha1/sha256 (hex) of serial or IMSI; not related to the ACS login. [C for these tests]
- → Most likely **random per device, generated by the ACS** (Axiros default). Cannot be proven with one unit;
  a second unit (or Odido) would settle it. [L]

What a fake CPE would therefore plausibly get (Axiros behaviour, not visible in our data): [G]
1. Whatever the ACS has queued for the claimed identity: GPVs (harmless), SPVs (e.g. fresh connection-request
   credentials if it presents `0 BOOTSTRAP`), and any pending **Download** (URL plus file-server username/password,
   firmware or config files). A CPE may also send `RequestDownload` to ask for files.
2. The ability to **overwrite the ACS's record** of another device: its ConnectionRequestURL, software version, WAN
   address, parameter values. Consequences: (a) management DoS for the real device; (b) the ACS later makes an HTTP
   GET with Digest auth to an **attacker-chosen ConnectionRequestURL** (SSRF from the ACS, and the victim's
   connection-request username; Basic would expose the password if the ACS ever falls back); (c) attacker strings in
   Inform values land in the Axiros database and operator UI (stored-XSS/injection surface).
3. Nothing in CWMP lets a CPE *read* other devices' data, and nothing in the firmware gives ACS operator/northbound
   credentials. **No path from these credentials to "control of Odido's server"** other than attacking the Axiros
   CWMP endpoint and UI with authenticated input. [C for the protocol/firmware, G for Axiros]

### 12.3 What the ACS can read with GetParameterValues (Q3)

- TR-098 mode (this unit): `cwmp_cm_get_values_tr98` (= `FUN_00189144` @0x189144, libztr69) looks up each
  parameter's attribute word with `zcfgFeTr98QueryParamListUnit`, then `FUN_00189010` @0x189010: attr `0x4000` →
  `"0"`; attr `0x1000` (password) → `""`, unless `TR069_FEATURE_Flag & 2` and the object path contains
  `PreSharedKey` and the name is `PreSharedKey`/`KeyPassphrase`. [C]
- TR-181 mode: `cwmp_cm_get_values` @0x17f3f8 + `show_password_parameter` @0x17f358, same rule (Wi-Fi
  `Device.WiFi.AccessPoint…PreSharedKey/KeyPassphrase` shown only with bit 2). [C]
- `TR069_FEATURE_Flag` = `ManagementServer.X_ZYXEL_Feature` (struct +0x32a4, loaded in `cwmp_init`); this unit: **1**
  → bit 2 clear → **Wi-Fi PSK/passphrase returned empty**. `X_ZYXEL_Feature` is not in the TR-098 name table, so the
  ACS cannot flip it by TR-098 SPV (it can via a config Download). [C value, L reachability]
- Attribute words read from the TR-098 tables in `libzcfg_fe_tr98.so` (RELATIVE relocations → name → attr):
  - **attr 0x1000 (blanked):** ManagementServer `Password`, `ConnectionRequestPassword`, `STUNPassword`; WAN PPP
    `Password`; login accounts `Password`, `DefaultPassword`, `PasswordHash`; DDNS `Password`; SMTP `AuthPass`;
    WLAN `PreSharedKey`, `KeyPassphrase`, `WEPKey`; `ConfigPassword`. [C]
  - **no 0x1000 (returned as stored):** cellular APN `Password` (attr 0x80; no APN auth on this unit, so empty);
    WPS `DevicePassword` (AP PIN); certificate `X_ZYXEL_PrivateKey` (no certificates on this unit); SIM `PIN`;
    `SENSE_License_Key`/`SENSE_Reset_Key`; tunnel `Key`. [C attrs, L that the handlers return real values]
- Usernames are not blanked (ACS `Username`, `ConnectionRequestUsername`, PPP/APN/account `Username`). [C]
- The blanking is cosmetic against a hostile ACS: **Upload "1 Vendor Configuration File"** sends the whole config
  (F-1507), whose `_encrypt_` fields use the firmware-wide key (page 04), and Download/LifeMote give root anyway. [C]

### 12.4 Management network exposure (Q4)

From the 29 Nov `SystemDebug.log` dump (addresses masked by Zyxel; only classes and prefixes noted) and config: [C]
- Management APN = `ccmni2` (`insertRuleCwmp : ifname ccmni2` ×5 in `all.log`; `ActiveBoundInterface=IP.Interface.3`).
  Own address: a **/29 link subnet in 100.64.0.0/10**, unchanged over the 5 days; it is also the "ExternalIPAddress"
  and the host part of `ConnectionRequestURL` in every Inform.
- Routes via `ccmni2`: the link /29, `ETH_AXESS` (a /29 in public space, contains the address `acs.indetel.net`
  resolved to) and `ETH_SPD` (a /29 in 10.0.0.0/8, contains the SP-trust /32). Default route via the internet APN
  (`ccmni3`). `ip rule`: only local/main/default, **no fwmark policy routing**.
- dnsmasq uses two per-domain nameservers for `acs.indetel.net`; both are public addresses outside the management
  routes, so with this table the **DNS lookups for the ACS name leave via the internet APN** (plain DNS). [L — a
  mangle/mark rule not in the dump could change this]
- `INPUT` on `ccmni2` (everything else falls to `DROP ! -i br+`):
  - `INPUT_CWMP`: TCP 7547 SYN from **any source**, limit 1/s burst 2; UDP 7678 from any source (no listener while
    STUN is off). Packet counters **0/0** → no connection request arrived during that boot.
  - `INPUT_SP_DOMAIN` → `SP_TRUST_DOMAIN`: TCP 443 from a /24 and a /32 in 10.0.0.0/8 (any non-LAN interface); only
    the /32 has a return route via the management APN.
  - `INPUT_SRV`: UDP 68; `INPUT_GENERAL`: established/related.
- **Source filter code** (`insertRuleCwmp` @0x1b9588, libzcfg_be): rules are written only if `ActiveBoundInterface`
  is set, always with `-i <ifname>`. `X_ZYXEL_V4TrustDomain`/`V6TrustDomain` (struct +0x32a8/+0x32e9) are **empty**
  on this unit (and not in any default), so no source restriction. Even when set, the loop emits the **TCP 7547 rule
  without `-s`** and only the UDP 7678 rule with `-s <net>` — the trust domain never restricts TCP connection
  requests. [C]
- **Listener binding**: `cwmp_httpserver_start` @0x141d58 → `cg_http_server_open_MARK` @0x129534 →
  `cg_socket_bind_MARK` @0x11e8e8 (libclinkc): bind address `"::"` (libztr69 `DAT_00199498`), then
  `setsockopt(SO_BINDTODEVICE, ifname)` and `SO_MARK = ifindex<<20` from `cwmp_get_ifname_mark`. So the listener
  accepts **only on the management interface**; LAN and internet-APN packets do not reach it. If
  `X_ZYXEL_ActiveBoundInterface` is empty, ifname is empty → bound to all interfaces and no `INPUT_CWMP` rules (LAN
  `br+` would then reach it through INPUT policy ACCEPT). [C]
- **Could another device on the management network reach a modem's 7547?** On the modem side: **yes** — any source
  that Odido's core delivers to the modem's management address is accepted, and SO_BINDTODEVICE makes the replies
  leave via `ccmni2` whatever the source. Whether the PGW forwards UE-to-UE traffic inside the management APN pool,
  and which Odido hosts can route into that pool, is operator-side and unknown. [C modem, G network]

Side note (not a finding): in the same dump the internet APN (`ccmni3`) had an address outside 10/8 and 100.64/10, and
`Service_SSH`/`Service_TELNET` drop counters were non-zero, i.e. it looked publicly addressed that day — reconcile
with the "CGNAT only" wording in F-3404/page 02.

### 12.5 Connection-request listener pre-auth bug, re-checked (Q5)

- Check order in `cwmp_httpserver_recieved` @0x140ad0: method must be `GET` → URI `strcmp` against the stored path →
  Digest check (`cg_http_request_check_digest_auth` @0x12cee8, which copies the client nonce before verifying,
  F-2104). [C]
- **The "secret" path is not secret**: `beTr69UpdateConnectionRequest` builds the URL with `FUN_00188668`
  @0x188668 (libzcfg_be): `"/" + uppercase hex of the first 15 bytes of MD5(<interface IPv4 string>)`, 30 characters.
  Verified: this unit's stored path equals that value, and so do all 10 `ConnectionRequestURL` lines in `all.log`. [C]
- So F-2104 needs only **reachability of TCP 7547 on the target's management address** — no Inform, no credential.
  Combined with 12.4: reachable from anything Odido's management network routes to a modem's `ccmni2`, never from the
  LAN or the internet APN, and only while CWMP is enabled (default; after any factory reset). Rate limit 1 SYN/s is
  no obstacle to a single-shot exploit. Impact if exploitable: heap overflow in the root `ztr69`; reliability not
  assessed. [C reach on the modem, G whether other subscribers can reach it]
- With **empty** connection-request credentials (defaults in every firmware, until the ACS sets them) the Digest
  check is skipped entirely: anyone with reachability can trigger Informs (DoS-level only). [C]

### 12.6 Do the CPE credentials grant anything beyond Inform? (Q6)

- **File transfers**: `cwmp_timer_expire_download` @0x111f74 and `cwmp_timer_expire_upload` @0x113a30 zero the
  server-info block (`memset 0x590`) and copy only the RPC's own Username/Password (+0x163/+0x264) — the ACS login is
  **not** reused for Download/Upload servers. [C]
- **FOTA**: `secfota.zyxel.com` with `auth_code=<IMEI>` (page 06) — unrelated to the ACS login. **LifeMote**: `curl
  --fail -k` without credentials. **XMPP**: object present, disabled, empty, no XMPP binary. **STUN**: off, empty. [C]
- **SP-trust HTTPS (443)** uses the web login (supervisor), not the ACS login. [C]
- The only places the ACS login leaves for another host: the **Basic downgrade** and **redirect forwarding** in
  `cwmp_http_request_post_with_auth`/`cwmp_soapreq_post` (F-2107). [C]
- Extra bug found on the way: **format string in `insertRuleCwmp`** — `snprintf(buf, 0x40, <V4TrustDomain>)` and
  `snprintf(tok, 0x40, <token>)` use the config value as the format (also in the copy `FUN_001b9584`). Writable by the
  ACS (TR-098 attr 0x80) and by LAN admin through the raw object write (F-908); runs in `zcmd` as root; libc is musl
  (`%n` supported). [C bug, L exploitable]

### 12.7 Answer to the owner's question

- **Odido's server:** the plain-text login lets anyone talk to the ACS **as a CPE**, nothing more. It enables
  impersonating other units (serial/IMSI are claimed, not proven), receiving what the ACS would send them, and
  poisoning their records (incl. an attacker-chosen ConnectionRequestURL → SSRF), plus fuzzing Axiros' CWMP parser and
  UI with authenticated input. No operator credential, no northbound API access. [C CPE side, G ACS side]
- **Other modems:** the login does **not** give control of other modems by itself — each modem trusts any ACS without
  needing that login (F-1501), and connection-request credentials are per-device. Real cross-modem risks are
  (a) anyone who can answer for `acs.indetel.net` (no certificate check; the name is resolved over plain DNS), and
  (b) the pre-auth listener bug now needing only management-network reachability (path = MD5 of the IP, no source
  filter). Both depend on Odido's network, not on the leaked login. [C code, G network]

### 12.8 New findings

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

### 12.9 What only Odido or a live test can answer

Only Odido (or Axiros documentation): whether the ACS binds `rid=`/serial to the SIM's management-APN source address
or RADIUS identity; whether the CPE login is shared across all Klik&Klaar units (very likely, same file); whether the
ACS is also reachable from the internet; whether UE-to-UE traffic is possible on `fwamanagement01.indetel.net`; whether
connection-request credentials are per device; what a `0 BOOTSTRAP` Inform for an existing serial triggers; whether
the ACS UI escapes Inform values and validates ConnectionRequestURL.

Safe, read-only, own modem only (no packets to Odido hosts beyond normal operation):
```
iptables -S INPUT_CWMP; iptables -t nat -S PR_CWMP; ip rule; ip route; iptables -t mangle -S | grep -i mark
netstat -lntup | grep -E ':7547|:7678'            # expect nothing while EnableCWMP=0
ls -l /proc/$(pidof ztr69)/fd 2>/dev/null | grep -c socket
grep -oE '"X_ZYXEL_(V4|V6)TrustDomain":"[^"]*"|"X_ZYXEL_Feature":[0-9]+|"X_ZYXEL_ActiveBoundInterface":"[^"]*"' /xdata/zcfg_config.json
cat /tmp/resolv.conf* /var/dnsmasq* 2>/dev/null | grep -i indetel   # which resolvers; do not query them
```
A local self-test of F-3504 (compute MD5 of the management IP on the device and compare with the stored path) is also
safe; print only the boolean.

Must **not** be done (touches Odido's network or other customers): logging in to the ACS with the shared login or
sending any Inform (fake CPE), sending `0 BOOTSTRAP`, `RequestDownload`, or a forged ConnectionRequestURL; scanning or
connecting to other 100.64.0.0/10 addresses on the management APN; DNS queries to the per-domain resolvers beyond what
the modem does itself; any test of F-2104 against a device other than the owner's own, and even on the own device only
from a lab path (LAN with a temporary bound-interface change), not across Odido's management network.
