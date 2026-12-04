**To:** Zyxel PSIRT — security@zyxel.com.tw
**Subject:** Vulnerability report — Zyxel NR5307 5G router, firmware V1.00(ACJG.1)NR53_b17D0430 (Odido NL)
**From:** [YOUR NAME], [YOUR CONTACT ADDRESS]
**Date:** [DATE]

Dear Zyxel PSIRT,

I am reporting a set of security issues in the Zyxel NR5307 5G indoor router as distributed by the Dutch operator
Odido ("Klik&Klaar"). I found them while researching a unit that I own. All testing was done on my own device,
from my own local network. I did not access any operator or Zyxel systems. I am reporting the same
operator-specific issues to Odido separately.

I propose coordinated disclosure: I will not publish details for **90 days** from the date of this email, or until a
fix is available, whichever comes first. I am happy to extend this if you are actively working on a fix. Please
confirm receipt and let me know a contact person and a tracking ID.

## Affected product

| Item | Value |
|---|---|
| Model | NR5307, hardware A0A |
| Firmware | V1.00(ACJG.1)NR53_b17D0430 (latest version delivered by Odido as of Dec 2026) |
| Platform | OpenWrt 21.02.7, MediaTek T830 / MT7990, Quectel RG620T-EU module |
| Customer code | ACJG (Odido, Netherlands) |

The code paths involved are generic Zyxel components (zhttpd, libzcfg_be, zcmd, periodic_FOTA, zyMultiboot). Other
NR/FWA models and other operator builds that share these components are likely affected as well.

## Summary

| # | Issue | Auth needed | Tested on device | Severity (my estimate) |
|---|---|---|---|---|
| 1 | AT command interface on TCP 17171 without authentication, incl. router-side factory commands (firmware download+install, boot-slot switch, serial/MAC write), a stack overflow and a hang on disconnect | none (LAN) | yes (firmware route verified up to the flash step) | Critical |
| 2 | Privilege escalation: any logged-in account can read/write any TR-181 object | admin (low-privilege) | yes | High |
| 3 | Command injection as root via DDNS settings | admin | yes | High |
| 4 | Firmware signature check is optional (controlled by the image header); no anti-rollback | firmware upload / MITM | code | High |
| 5 | TLS certificates not verified for FOTA, TR-069 ACS and Lifemote downloads | network position | code + config | High (combined with 4) |
| 6 | Unauthenticated information disclosure (IMEI, cell ID, TAC) | none (LAN) | yes | Medium |
| 7 | Unauthenticated denial of service of the web server | none (LAN) | yes | Medium |
| 8 | Authenticated requests crash the web server | admin | yes | Medium |
| 9 | Unauthenticated, CSRF-able "restore default" flag wipes data on next upgrade | none | yes | Low–Medium |
| 10 | Firmware-wide static keys for stored secrets; image encryption key recoverable from rootfs | file access | code | Medium |
| 11 | Supervisor password fallback derived from serial number | — | code | Medium |
| 12 | zyMultiboot: unauthenticated firmware/config flashing from the LAN at boot | LAN, at boot | code | Medium |
| 13 | Second login endpoint without lockout | none | code only | Medium |
| 14 | Privacy: every client DNS query logged to persistent flash; logs survive factory reset | — | yes | Medium |
| 15 | Further code-level weaknesses (format string, unescaped shell/config construction) | various | code only | Low–unknown |
| 16 | Command injection as root via static-route and IPv6-address parameters | admin (via issue 2) | yes | High |
| 17 | Secure boot not enabled in eFuse on production units | — | yes | High (with 1/4) |
| 18 | TR-069 "X ZYXEL Script" download enabled and executed as root; config upload of all secrets | ACS impersonation (see 5) | code + config | High |
| 19 | UPnP IGD: unauthenticated command injection and arbitrary port mappings | none (LAN; IP-routed WAN) | code (not reachable on cellular WAN) | High |
| 20 | zcfg message sockets world-writable (0777); zysh newline bypass | local user / admin shell | perms yes, rest code | Medium–High |
| 21 | EasyMesh (when enabled): unauthenticated credential disclosure, heap overflow in 1905 reassembly | LAN | code | Medium |
| 22 | Serial console root password identical across units; Wi-Fi password in world-readable file | physical / local | yes | Medium |
| 23 | Wi-Fi driver (mt_wifi.ko): heap overflow in Multi-Link element defragmentation from beacons; 1-byte stack write via 802.11k Neighbor Report Request | over the air | code | High–Critical |
| 24 | ZyEE action handler: container name reaches a root `system()` (any logged-in session, GET); `../` in DEL deletes directories as root | any session | yes (root command execution verified) | High |
| 25 | Firmware_Upgrade handler has no privilege check (admin can upload); ROM-D save copies live config so injected values survive factory reset | admin / any session | code | Medium–High |
| 26 | TR-069 client: heap overflows in Digest handling (client and connection-request listener), TR-181 stack overflow without canary, credentials sent with Basic auth and across redirects | fake ACS / mgmt network | code | High |
| 27 | Kernel modules: mapfilter netlink without capability checks (traffic rules, OOB read); hw_nat DS-Lite parser reads 800 bytes past the IPv6 header | local user / remote routed IPv6 | code | Medium |
| 28 | EasyMesh (when enabled): further stack/heap overflows in mapd and p1905_managerd TLV parsing | LAN (+ possibly pre-handshake Wi-Fi) | code | Medium |

## Details

### 1. Unauthenticated AT command interface (atcid, TCP 17171)
`atcid` listens on `0.0.0.0:17171`. The firewall drops this port from the WAN and from the guest SSID, but on the main
LAN/Wi-Fi it accepts raw AT commands with no authentication. I sent only `AT` and `ATI`, which returned `OK` and the
module identification. Any device on the LAN, including a compromised IoT device or a browser exploit chain, can
control the cellular modem: change bands or RAT, detach, change APN or PDP contexts, read IMSI-bearing responses, and
possibly send SMS.
**Suggested fix:** bind atcid to localhost or a Unix socket, or require authentication; filter commands.

### 2. Privilege escalation via the generic object handler in zhttpd
Any URL `/cgi-bin/<anything>?oid=RDM_OID_<object>` reaches the generic handler (`zHttpRESTfulHandle`, `FUN_0012458c`
in my analysis). Apart from the user-account objects, it applies no level or deny-list check. Logged in as the
customer `admin` account (level "medium"):
- `GET …?oid=RDM_OID_MGMT_SRV` returned the TR-069 object, including the ACS password and the connection-request
  password **in plain text**.
- `PUT …?oid=RDM_OID_MGMT_SRV&iid=[0,0,0,0,0,0]&sessionkey=<key>` with `{"PeriodicInformInterval":3601}` changed this
  supervisor-only parameter. I verified the change with `ztr69cli` and restored the original value.

The page/privilege model that `zcfgFeDalHandler` enforces for `/cgi-bin/DAL` is therefore bypassed completely. The
per-URL privilege function (`FUN_001344dc`) is a stub that always returns "allowed" and is only reachable from an
unused handler.
**Suggested fix:** enforce the same level and deny-list checks in the generic handler, or remove it for non-supervisor
sessions; never return credentials in GET responses.

### 3. Command injection as root via DDNS (publicly known in the Dutch community since May 2026)
`beDynamicDnsStart` (libzcfg_be) concatenates `UpdateURL` and `HostName` unquoted into an `ez-ipupdate` command and
writes it as a line to `/var/spool/cron/ddns/root`. BusyBox crond executes that line via `/bin/sh` as root. A newline
in `UpdateURL` adds arbitrary cron lines. zhttpd performs no server-side special-character filtering: the configured
`BlockSpecialChar` list is only enforced in the browser. The DDNS fields are even on an exemption list. An
`admin`-level user, or anyone with an admin session, can gain root. This is already circulating publicly as a "root
script" for this model.
**Suggested fix:** validate DDNS fields (hostname/URL grammar), quote or escape arguments, and avoid generating cron
lines from user input; enforce input filtering server-side.

### 4. Optional firmware signature; no anti-rollback
In `zcmdReqFirmwareUpgrade` (zcmd), the RSA-4096/SHA-512 signature over the image is only verified when the header
field at offset `0x84` equals 1. With 0 the image is accepted after CRC and model checks only ("The fw is not
encrypted, continue to normal upgrading"). `zyxelCheckFwVer` is a stub, so older images are accepted, and FOTA treats
any differing version as an update. The inner OpenWrt check passes because `ucert` is absent. As a result, anyone
able to supply an image (web upload, TR-069 Download, FOTA under a MITM, zyMultiboot) can install unsigned firmware.
**Suggested fix:** always require a valid signature; make the flag informational only; add version-based
anti-rollback.

### 5. TLS certificates not verified
- `periodic_FOTA` downloads with `wget --no-check-certificate`. The meta file is not signed: its `Signature` field is
  an AWS S3 pre-signed URL signature, not a firmware signature. The request also carries the IMEI in plain text as
  `auth_code`.
- The TR-069 client has `X_ZYXEL_CheckCertificate=false` in the operator configuration.
- The Lifemote agent downloader uses `curl -k` and runs the downloaded script as root.

Combined with issue 4, a network-level attacker could push unsigned firmware or root scripts whenever these features
are enabled.
**Suggested fix:** verify TLS against a pinned CA, sign the FOTA meta file, and authenticate devices with something
other than the IMEI.

### 6. Unauthenticated information disclosure
Without a session, `GET /getCellularBasicInformation` returns the IMEI, cell ID, TAC, PCI and radio data. Cell ID plus
TAC give the approximate location. `/getBasicInformation`, `/getDefaultInformation`, `/getCustomizationData` and
`/getWebGuiFlag` return model, firmware, a default password string and feature flags.
**Suggested fix:** require authentication for all of these except what the login page strictly needs.

### 7. Unauthenticated denial of service of zhttpd
A single unauthenticated `GET /DevInfo_Get` or `GET /deviceInfo.page` crashes zhttpd with SIGSEGV. One crash is in
json-c called from `FUN_001294ac`, which looks up LAN interface objects; another is in libclinkc. A core dump is
written to `/tmp/coredump`, and a watchdog restarts the server after 2–4 seconds. This is repeatable, and all
sessions are lost on each crash.

### 8. Authenticated requests crash zhttpd
Every authenticated `PUT` to the generic handler in issue 2 that I made crashed zhttpd (SIGSEGV in libc called from
json-c) after the value was written (3 out of 3).

### 9. Unauthenticated "restore default" flag
`GET /tagRestoreDefaultFlag` needs no session or CSRF token and creates `/tmp/tagRestoreDefaultFlag`. zcmd's upgrade
path then wipes `/xdata` and `/xlog` on the next firmware upgrade. Any web page the user visits can trigger it. I
verified that the flag file was created, then removed it.

### 10. Static keys
- Values stored as `_encrypt_…` in the configuration use AES-256-CBC. The key is derived from a constant assembled in
  zcmd (`zcmdInit1…6`) with a fixed salt, so it is identical on every unit and deterministic.
- Secrets in the manufacturing record (`.xmrd`, `__encrypted__`) use a constant from `libzyenckey.so`.
- The AES passphrase for encrypted firmware images is wrapped with the RSA private key and unwrapped with the public
  key shipped in `/rom/etc/pubKey.pem`, so anyone with the rootfs can decrypt images.
- No layer has integrity protection.

Anyone with a configuration file or MRD dump from any NR5307 can decrypt these values. Backups use a per-device
passphrase, which is good, but are still unauthenticated CBC.

### 11. Supervisor password fallback
When the MRD master password is absent, the supervisor/root password is derived from the serial number only
(`zcfgBeCommonGenKeyBySerialNum` Method2: MD5 → hex → MD5 → hex → every third character, 8 characters). The "new"
algorithm (Method3) is gated on serial numbers from year 2100 onwards, so it never applies. Serial numbers are
printed on the device label.

### 12. zyMultiboot
At every boot `zyMultiboot` listens on the LAN for about 10 seconds (UDP 5631, multicast 225.0.0.0) and accepts
firmware, ROM-D or configuration with only a byte-sum checksum. It has no authentication and the model check can be
bypassed. It only accepts unsigned images.

### 13. Second login endpoint (code analysis only)
`/UserLoginCheck` (`FUN_00113384`) authenticates without the retry counter and lockout used by `/UserLogin`, and
accepts the password without the RSA/AES wrapping. I did not test this on the device.

### 14. Logging and data retention (privacy)
- dnsmasq runs with `-q`. Every DNS query from every client, together with DHCP leases (MACs, host names) and Wi-Fi
  associations, is written to flash through hourly log archives (`/data/xlog`, about 245,000 lines in 5 days).
- `NVLOG/system.log` (public IP per connection) and `pwrmonitor.txt` (power every 5 minutes) are never rotated.
- A factory reset does not clear `xlog/` or `xnvfile/`. My second-hand unit still contained the previous customer's
  connection history from April 2025 to February 2026.

### 15. Further weaknesses found in code (not tested)
- The account username is used as a format string in a login path (`FUN_001316ec`).
- SMS send (`zcfgFeDalCellWanSmsAdd`) passes To/Content to `system()` unescaped.
- The syslog server and log format fields are written unescaped into the syslog-ng configuration.
- ZyEE (`zyeecmd`) command lines are built from unescaped fields.
- Account names and passwords can inject lines into `chpasswd` and `/etc/passwd`.
- Certificate import logs the private-key password to the console.
- The firmware ships Wi-Fi certification daemons (`mtk_dut`, `wfa_dut`) with extensive `system()` use. I did not
  find them running.

### 1 (addendum). Router-side commands on the AT port
atcid loads Quectel's `libql_atcmd.so`. Its commands run inside atcid as root, and the only filtering is a 7-character
blacklist. Verified with test/read forms only:
- `AT+QXQCN=?`, `AT+QBOOTCTRL=?` (returns `("reset","switch")`) and `AT+QFOTADL=?` / `AT+QFOTAUPG=?` all answer
  without authentication.

**Unauthenticated firmware replacement, verified up to the flash step on my unit:**
1. Without authentication, `AT+QFOTADL="http://<lan-host>/<file>"` downloaded an arbitrary file to
   `/tmp/sysupgrade.bin` and replied `OK`. I used a harmless text file.
2. In the same session, `AT+QFOTAUPG` replied `OK`, and atcid (root) started `/sbin/sysupgrade -v
   /tmp/sysupgrade.bin` (syslog: `atcid[…]: upgrade: upgrade image decompress check`). My file was not an archive, so
   sysupgrade rejected it at its first check. Nothing was flashed.
3. This route calls `sysupgrade` directly and bypasses zcmd's Zyxel header, CRC, model and signature checks. The
   remaining checks are format checks only: a gzip tar containing `vendor_info`, gzip magic, optional fwtool metadata,
   and `ucert` absent. A self-made unsigned archive with only `vendor_info` and a README passed all checks in
   `sysupgrade -T` (test mode, exit 0).
4. Secure boot is disabled in eFuse (issue 17).

Together this means any device on the LAN can very likely install arbitrary, persistent firmware without
credentials. I deliberately did not perform an actual flash.

**Unauthenticated control-flow hijack, verified:**
- `AT+QXQCN=0<120×'A'>,1` overflows the 64-byte stack buffer in `quectel_at_qxqcn_hdlr` (libql_atcmd 0x110e40,
  `snprintf(local_48+8, 0x7f, …)`).
- atcid (root, non-PIE, library without stack canary) crashed with **PC = 0x41414141414141 and
  LR = 0x4141414141414141** (core dump). The program counter of a root process is therefore attacker-controlled from
  one unauthenticated LAN request.
- I chose the payload so that the truncated command contained no sysfs redirect, and did not attempt code execution.

Other router-side commands (code): A/B slot switch, reboot/power-off, writing serial number and Wi-Fi MAC, ADB
control, GPIO, clock.

**Hang:** after a client disconnected (observed after a QFOTADL session), atcid spun in a busy loop reading the closed
socket (strace: `read(13, "", 6144) = 0` thousands of times per second). It stopped accepting new connections until it
was restarted. A single HTTP request to port 17171, as a web browser would send it, triggers the same hang (verified).
- `quectel_at_qxqcn_hdlr` (libql_atcmd 0x110e40) writes up to 127 bytes into a 64-byte stack area. The library has no
  stack canary and the binary is not PIE.

### 16. Command injection as root via TR-181 parameters
`zcfgBeStaticRouteAdd` builds `route add -net <DestIPAddress> netmask <DestSubnetMask> …` and `beIpv6AddrSetup`
builds `ip -6 addr add <IPAddress> …`. Both run through `system()` without escaping, and their validators are stubs.

Verified with a harmless marker command on my unit; both were restored afterwards:
- `Device.Routing.Router.1.IPv4Forwarding.{i}.DestSubnetMask`
- `Device.IP.Interface.1.IPv6Address.{i}.IPAddress` (LAN, IPv6 disabled)

Both created a file owned by root. I set the values through the configuration back end. The admin account can write
these objects through the generic handler (issue 2), so admin → root follows.

### 17. Secure boot disabled
`AT+QSECBOOT="status"` returned 0. The handler only reads `mtk-devinfo0` at offset 0x140, the secure-boot eFuse word.
seccfg is all zeros. Images carry an RSA-2048/PSS certificate chain. With the fuse unset, the boot ROM does not verify
the preloader. The software chain is still enabled: the preloader and lk carry secure-boot config 0x11, lk verifies
each image against its built-in root key and panics on failure, and the signed boot image's dm-verity table rejects a
modified rootfs. The weak point is the unverified preloader: a one-byte change there and in lk (0x11 → 0x00) would
disable all checks persistently (code analysis, not tested). The signing keys match no public MediaTek test key I could
find. Combined with issue 1, an attacker on the LAN can install older official images and change the unverified data
partitions without authentication.

### 18. TR-069 script download
`cwmp_sess_file_handler` (libztr69 0x127574) saves a Download of type "X ZYXEL Script" to `/tmp/script_downloaded`
and runs it with `system()` as root. `DownloadScriptTR69` is `true` in the operator configuration and certificates
are not checked (issue 5). Anyone who can impersonate the ACS therefore gets root. Related ACS-controlled paths:
- An Upload of type "1 Vendor Configuration File" sends the full configuration, including all credentials, to an
  ACS-chosen URL.
- A Vendor Configuration File ending in `romd` replaces the factory defaults (ROM-D), which survive a factory reset.
- The Lifemote agent URL is written unquoted into a script that is fetched with `curl -k` and run as root.
- ChangeDUState passes ACS values into `zyeecmd` via `popen`, and opkg installs packages without signature checks.
- Plain `http://` ACS and download URLs are accepted (`cwmp_http_request_set_sslctx`, libztr69 0x14288c, only checks
  certificates when `X_ZYXEL_CheckCertificate` and `CheckCertificateCN` are set).
- The connection-request handler prints its password to stdout.

For balance: the MediaTek GNSS daemon (mnld) and the AFC client verify TLS correctly, and I found no exposure of a
location fix.

### 19. UPnP IGD (zupnp)
- `NewInternalClient` and `NewRemoteHost` (15 characters each) are placed unquoted into `iptables` commands that run
  via `system()` in AddPortMapping/DeletePortMapping.
- There is no authentication or requester check; any LAN host can create, list and delete mappings for any other
  host.
- SUBSCRIBE accepts arbitrary CALLBACK URLs.

On my cellular-only unit AddPortMapping is refused at the WAN object type check, so I could not reproduce it there.
Units with an IP-routed (Ethernet) WAN are likely affected.

Verified on my unit:
- `description.xml` (no authentication) contains the device's real serial number.
- An unauthenticated SUBSCRIBE was accepted with a CALLBACK to an arbitrary LAN address and to an internet address.
  zupnp immediately opened TCP connections to both, the external one via the WAN (CallStranger class,
  CVE-2020-12695).

### 20. Local privilege boundaries
- The zcfg message sockets in `/var/lib/.sock` are mode 0777 and zcmd (root) does not check the caller. The
  privilege check (`zyshPrivilege`) runs in the client.
- zysh's filter does not block newline, and `traceroute`/`tcpdump` build `system()` strings.

An admin with shell access is therefore likely able to reach root (code analysis).

**Verified:** running as `nobody` (uid 65534), `ztr69cli` could both read and change configuration through zcmd.
Combined with issue 16, any process on the device can escalate to root.

### 21. EasyMesh
When enabled, the controller answers WPS M1 from any LAN host with M2, which carries the Wi-Fi and backhaul
credentials. `reassembly_fragment_queue` in p1905_managerd has a heap overflow. EasyMesh is disabled on my unit.

### 22. Physical and local
- The serial console uses a root password hash from the firmware's `/etc/shadow`, identical on all units.
- `/etc/map/wts_bss_info_config` holds the Wi-Fi password and is world-readable.

### 23. mt_wifi.ko over-the-air parsing (code analysis)
- `parse_multi_link_ie` (0x2cf320) allocates 0x240 bytes, but the reassembly size check in
  `defrag_multi_link_per_sta_profile` (0x2ceb98) reads the wrong byte and always passes. Up to about 1,170 bytes are
  copied, about 150 of them attacker-controlled beyond the allocation.
  - The trigger is a beacon or probe response with two Multi-Link elements, processed via
    `PeerBeaconAndProbeRspSanity`, even though the AP runs in Wi-Fi 6 mode.
  - Reachability (follow-up analysis): the two gating flags are the ATE test-mode checks and are off in normal AP
    operation. In AP mode every received beacon goes `ap_dev_rx_mgmt_frm` → sync state machine →
    `PeerBeaconAndProbeRspSanity` without needing an associated station. Multi-Link parsing depends only on frame
    content, not on `WirelessMode` or `MldGroup`. The driver never programs an RX filter for foreign beacons
    (`MtfAsicSetRxFilter` is not called), so the firmware default decides; I could not confirm it offline
    (`get_site_survey` is not supported). If foreign beacons pass, this is a pre-authentication, zero-click heap
    overflow from any transmitter in radio range. The 2.4 GHz 20/40 coexistence scan is a second path.
- `RRM_PeerNeighborReqAction` (0x388520) writes `buf[ssid_len] = 0`, where `ssid_len` (0–255) comes from the frame.
  It is a single zero byte at a chosen stack offset past the canary. No daemon takes over neighbor requests (the
  hand-off flag is set only by RRM command 8, which no shipped binary sends), so the driver handler always runs.
  Reachable by an associated station that does not negotiate PMF (PMF is optional by default); whether the frame is
  accepted before the WPA2 handshake completes is not confirmed.
- Association request RSN/RSNXE elements are copied at len+2 into 255-byte fields.

### 24. ZyEE action handler
`/cgi-bin/ZYEEACT?action=NEW?name=<name>` (`FUN_0011ae5c`) is available to any logged-in session, via GET without a
session key. It sends `zyeecmd new <name>` to esmd (root). `zyeecmd` then puts the name unescaped into
`system("cp -av …/zyee/<name>/lxc.conf …")`. `action=DEL` with `../` reaches `rm -rf` on arbitrary directories.

**Verified on my unit** as the `admin` account (level medium):
- `GET /cgi-bin/ZYEEACT?action=NEW?name=$(touch$IFS$1zyR9)` created `/zyR9` owned by root.
- The name is taken from the URI without URL decoding.
- A plain name creates a real container as root.

Every delete path (`ZYEEACT DEL`, the TR-181 ExecEnv Action, `zyeecmd del`) runs
`rm -rf /misc/modsw/tr157du/zyee/<name>` through the shell. A name containing a command substitution therefore
expands to the container root directory. I removed my test entry manually to avoid that.

### 25. Upload handlers
- `Firmware_Upgrade` (`FUN_00116ed8`) performs no privilege check, although the GUI hides the page from admin.
  Verified: an admin upload of a non-image was processed and rejected on content (`ZCFG_INVALID_IMAGE`), and the
  rejected file was left in `/tmp`.
- `ROMD?action=save` copies the live configuration unfiltered to `/xnvfile/romd`, which is loaded when the main config
  is missing. Verified: as admin it wrote a 173,781-byte plain copy of the live config. Values injected through
  issues 2/16 therefore survive a factory reset.
- Multipart uploads are written to `/tmp` before authentication and without a size limit. Verified: an
  unauthenticated POST left `/tmp/file_XXXXXX` with the uploaded data until the 401 response was sent.

### 26. TR-069 client parsers
All reachable for anyone able to impersonate the ACS (certificates are not checked, issue 5):
- Heap overflows in `cg_http_request_generate_digestHeader` (nonce `strcpy` into 0x200; `strcat` of
  algorithm/opaque).
- The connection-request listener copies the client's Digest nonce into a heap block before authentication
  (`cg_http_request_check_digest_auth`).
- A stack overflow without canary in `cwmp_rpc_convert_TR181_Interface_value` (`strcpy` into 1031 bytes) for TR-181
  `*.Interface`/`*.LowerLayers` values.
- The client sends the ACS credentials in Basic auth when the server asks for it, and forwards them across redirects,
  including to `http://`.
- Command injection via TR-098 `X_ZYXEL_EXT.L2DevCtrl_FWURL` (only parentheses escaped).

### 27. Kernel modules
- mapfilter's netlink protocol 26 (`recv_nlmsg`) has no capability check: any local user can install DNS-drop lists
  and DSCP/VLAN rewrite rules. Counts inside the message are trusted, which causes out-of-bounds reads.
- In hw_nat, `ppe_parse_layer_info`/`ppe_parse_layer_med` locate the inner IPv4 header of DS-Lite packets at IPv6
  header + 0x320 instead of + 40 (`add x21,x21,#0x320`), on forwarded traffic.
- The conninfra conndump generic-netlink family lacks `GENL_ADMIN_PERM`.

### 28. EasyMesh daemons (only when EasyMesh is enabled)
- mapd's HE-capabilities TLV copies up to 255 bytes into a 48-byte stack buffer.
- mapd's R3 Device Inventory TLV causes a heap overflow.
- p1905_managerd's DPP chirp TLV copies 255 bytes into 32 bytes, inside the AP-Autoconfiguration Search, before any
  role check.
- mapd's MBO non-preferred-channel parsing overflows client entries.

### 29. wapp
- No IAPP code is present (the CVE-2024-20017 path is absent) and wapp has no network listener.
- `0x484b08` → `0x482fac` runs `system("sed -i 's/KEY.*/KEY=<SSID or PSK>/g' /data/map_cfg_agent_bh_profile.txt")`
  with the backhaul SSID/passphrase received over WPS. A single quote breaks out of the quoting (root). It runs before
  the checks that gate the related `wps_bh` path. It needs the agent backhaul-WPS mode (EasyMesh WPS-PBC); I did not
  confirm reachability, and wapp was not running on my unit.
- `0x496114` copies an MSCS descriptor by its own length byte without checking the frame length (heap over-read, low).
- wapp is started outside procd and is not restarted after a crash. The start script calls `/sbin/l1dat`, which is not
  in the firmware.

### 30. Per-device secrets protected by a firmware-wide key
- The MRD (`.xmrd`) at 0x7200 holds the EC P-256 private key of the Zyxel Cloud device certificate stored at 0x5200.
  It is protected only with the `_encrypt_` static key that is the same in every firmware, so anyone with a copy of
  the file can recover the device's cloud identity. It survives a factory reset. No b17 code reads it.
- The AEE crash database in `/data/log/aee_exp` is a ZIP with ZipCrypto members whose password is the same on every
  unit (`ae_db_xx_secret` in `libaed.so`). It contains copies of modem NVRAM and survives a factory reset.

### 31. AT port: further handlers
- `AT+QBOOTMODE="download"` (0x10ca94) reboots the device into flash-download mode without authentication (DoS).

### 32. Kernel crash observed in the field
A kernel exception on my unit (Jan 2026, 55 days uptime) was a write to `LIST_POISON1+8` in `vchan_tx_submit`, called
from `serial8250_tx_dma` in the `mtk_uart_apdma` completion path, preceded by days of `skip free for NULL PTR` /
`flush TX -110` messages every ~60 s. This looks like a use-after-free race in the UART DMA driver. I found no remote
trigger.

### 33. TR-069 connection-request listener and related
- The ConnectionRequestURL path is `MD5(<interface IP>)` in uppercase hex, truncated to 30 characters. Anyone who knows
  a device's management address can compute it, so it adds no secrecy.
- `INPUT_CWMP` accepts TCP 7547 from any source on the management interface. The trust-domain feature
  (`insertRuleCwmp`, zcmd 0x1b9588) only ever filters UDP, never TCP. Combined with issue 26 (the Digest nonce is
  copied into a heap block before authentication), the pre-auth path needs only TCP reachability to the device's
  management address: no Inform and no credential.
- **Format-string bug:** `insertRuleCwmp` passes `X_ZYXEL_V4TrustDomain` / `V6TrustDomain` (each comma-separated entry)
  as the format argument of `snprintf` in the root zcmd process. Both the ACS and the LAN admin account (via issue 2)
  can write these values.
- GetParameterValues blanks parameters flagged as passwords, but not the APN password, WPS AP PIN, certificate private
  keys or SIM PIN.
- The CPE→ACS login has no per-device element: the factory/operator configuration ships one username/password for all
  units and there is no client certificate. TR-069 Amendment 6 §3.4.4 recommends `OUI-Serial` usernames with unique
  per-device passwords. Supporting per-device credentials (e.g. derived from a per-unit secret in the MRD) would let
  operators follow that guidance.

### Version history
I compared the four Odido releases (b7D0528, b9D0806, b11D0326, b17D0430). All four are signed with the same keys,
and all their certificate version fields are 0.
- The generic object handler (issue 2), the unauthenticated zhttpd crash (issue 7), the AT port with
  QFOTADL/QFOTAUPG (issue 1), TR-069 script download and the 0777 zcfg sockets are present in all four.
- b11 added `denyHandlerMedium` to the DAL but left the generic handler and DDNS open.
- b17 added further unauthenticated AT handlers (QADBCTL, QSECBOOT, QKENDC, ERAT).
- A downgrade to older images is very likely accepted.

## Notes
- Issues 1–3, 6–9 and 12–13 need access to the LAN (and for 2, 3 and 8 an admin session); I found no service
  reachable from the WAN on this build, apart from port 443 for the operator's management networks. Issues 4 and 5
  require the ability to supply an image or a network position between the device and its update/management servers.
- I can provide decompiled function references, offsets and test logs on request.
- I have not tested any operator infrastructure (ACS) and will not do so.

Kind regards,
[YOUR NAME]
