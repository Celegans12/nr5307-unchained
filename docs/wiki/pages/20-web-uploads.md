# 20 — Web uploads and file handlers (zhttpd / zhttpd_rest / libclinkc)

Static analysis only (round 8, 2026-12-04); nothing was sent to the device. Findings **F-2201 … F-2210**.
Confidence: **[C]** confirmed in decompiled code, **[L]** likely (code chain read end to end, not run), **[G]** guess.

Evidence: `decompiled\zhttpd_full.c`, `zhttpd_rest_full.c`, `zcmd.c`, `decompiled\all\libclinkc.so.c`,
`all\zycfgfilter.c`, `all\esmd.c`, `all\zyeecmd.c`; rootfs `bin\zhttpd`, `bin\zycfgfilter`, `bin\zyeecmd`,
`etc\init.d\zyee-init.sh`. Helper scripts (URL table, zycfgfilter tables → object names) are in the round-8
scratch folder; the decoded tables are reproduced below.

---

## 1. How an upload reaches a handler

1. **libclinkc parses the body before zhttpd sees the request.** `cg_http_request_read` @ `0x130638` reads the
   request line (max 0x400 bytes) and headers, and for any non-GET request with
   `Content-Type: multipart/form-data; boundary=…` calls `cg_http_packet_parse_multipart` @ `0x123a5c`
   (boundary copied with `snprintf("--%s", 0x100)`). Every part with a `filename="…"` is streamed to a new
   file from `tempnam("/tmp","file")`; the user's file name and the form field name are only stored as
   attributes (`cg_file_setfilename`, `cg_file_setvalname`). Loop limits: `Content-Length` (read as `int`) and
   15 failed reads; **no size cap**. The temp files are deleted only when the request object is cleared for
   the next request (`cg_http_request_clear` → `cg_filelist_real_delete`). [C]
2. Only after that does the server loop (`0x129f..`, a single `select()` loop over all client sockets) call
   zhttpd's listener, which applies the session check (page 07). Both `zhttpd` (80/443) and `zhttpd_rest`
   (20443) link libclinkc. [C]
3. The URL table (`.data.rel.ro` 0x15e010, pairs *URL, handler*, decoded from the RELATIVE relocations) has **no
   privilege field**; together with F-705 every `/cgi-bin/*` upload handler is open to any logged-in account
   (admin "medium" and user "low" included). POST/PUT/DELETE need `sessionkey`; GET needs only the cookie. [C]
4. All handlers `mv` the libclinkc temp file (server-generated name) to a fixed path, so the **client's file
   name never reaches a shell**. [C]

| URL | Handler | Form field | Destination / next step |
|---|---|---|---|
| `/cgi-bin/Firmware_Upgrade` | `FUN_00116ed8` | `filename` | zcmd 0x13 `zcmdCheckImage` on temp file → `mv` to `/tmp/firmwareUpgrade` → zcmd 7 `zcmdReqFirmwareUpgrade` (mode 1) |
| `/cgi-bin/Online_Firmware_Upgrade?action=online` | `FUN_00112658` | — | curl download → `/tmp/firmwareImg.zip` → `unzip -d /tmp` → 0x13, 7 on `/tmp/firmwareImg.bin` |
| `/cgi-bin/Backup_Restore?action=Restore` | `FUN_001164e8` | `mtenRestoreCfg` | `mv` → `/var/restoreConfig`; zcmd 0x14 (check) then 8 (`zcmdReqRestoreDefault`) with `"/var/restoreConfig,<login user>"` |
| `/cgi-bin/Certificates?action=import_local|import_ca` | `FUN_001160c0` | `certImportFileName` | `mv` → `/var/local_cert` → openssl → new `Security.Certificate` object |
| `/cgi-bin/DECT_Firmware_Upgrade` | `FUN_001195cc` | `filename` | `mv` → `/var/DectFirmwareUpgrade`, nothing else |
| `/cgi-bin/Phonebook?action=Restore` | `FUN_001197dc` | `mtenRestoreCfg` | `mv` → `/var/phonebook.dat`, message to voice eid 0xc |
| `/cgi-bin/Status?action=Wwan_Upgrade` | `FUN_0011757c` | — | stub, always 400 |
| `/cgi-bin/ROMD?action=save|clean` (POST) | `FUN_0011f6d8` | — | zcmd 0xce `zcmdReqRomdSave` / 0xcd clean |
| `/cgi-bin/ZYEEACT?action=NEW|DEL|START|STOP?name=` | `FUN_0011ae5c` | — (URI) | esmd → `zyeecmd <act> <name>` as root |
| `/cgi-bin/MultiLangSave` | `FUN_0012a0b8` | JSON `currLang` | `CurrentLanguage` (≤ 64 chars), no file |

`zhttpd_rest` has no upload handler of its own (only the shared libclinkc parsing).

---

## 2. Firmware upload (Q1)

- `FUN_00116ed8`: POST → `zcfgFeReqSend(0x13, <tmp>)` (`zcmdCheckImage`: magic, header length, CRCs, model,
  page 06) → `system("mv <tmp> /tmp/firmwareUpgrade")` → reply → `zcfgFeReqSend(7, "/tmp/firmwareUpgrade")` →
  `zcmdReqFirmwareUpgrade(...,1)`. Return −0x13 ("needs factory reset") parks the file and a later **PUT** by
  any session continues the upgrade (`DAT_00162290`). No size limit beyond tmpfs; no level check. The admin GUI
  hides the page but the handler is open (F-705). The RSA-4096 signature is still checked only when header flag
  0x84 = 1 (F-602), and images can be decrypted and rebuilt (F-603). **→ F-2204.** [C code chain]
- Online upgrade `FUN_00112658` downloads from the URL learned from the FOTA server (`FUN_0011084c`):
  `curl_easy_setopt(0x40 = CURLOPT_SSL_VERIFYPEER, 0)`. The ZIP is unpacked by
  `system("unzip /tmp/firmwareImg.zip -d /tmp")`; BusyBox **1.33.2** strips `../` (`strip_unsafe_prefix`,
  "removing leading … from member names"), so no traversal, but a WAN man-in-the-middle can place extra files
  in `/tmp` and supply the image, which then goes through the same check/flash as above. **→ F-2205.** [C/L]

## 3. Configuration restore, ROM-D (Q2)

**Pipeline** (`zcmd.c` 10930–11030, 11652–11990): `CheckzcmdReqRestoreDefault` copies the upload to
`/tmp/zcfg_config.encrypt`, decrypts with the per-device passphrase (page 04), requires JSON with
`X_ZYXEL_LoginCfg`. Then `zcmdReqRestoreDefault` decrypts again (plain JSON is accepted only when **no** user is
passed — internal callers, not the web), runs
`zycfgfilter restore "<user>" /xdata/zcfg_config.json <file> <file>` (user escaped with
`zyUtilBackslashInForEcho`), drops `SoftwareModules`, writes `/xdata/zcfg_config.json`, reboots. Integrity =
AES-256-CBC with the device passphrase, no MAC (page 04).

**zycfgfilter restore** (`FUN_00105a74`): level `high` (supervisor group) → `cp` the upload unchanged. Other
levels → start from the **current** config and copy in, from the upload, only objects belonging to the
"pages" listed in the account's `Page` string (`FUN_00103954`, `FUN_001034a8`, `FUN_00105714` →
`FUN_0010467c`, whole JSON subtree per object). Decoded page table (`bin/zycfgfilter` 0x158d48):

| Admin page (from `LogGp.2.Page`) | Objects copied from the upload |
|---|---|
| Broadband | DSL, ATM, PTM, Ethernet, USB, Bridging, PPP, **IP**, **Routing**, IPv6rd, DSLite, DNS, NAT, DHCPv4/v6, IEEE8021x, IGMP, MLD, WWAN_BACKUP, **Cellular** (+Interface, AccessPoint, IP_PassThrough) |
| Wireless / Home_Networking / NAT / DNS / Firewall | WiFi, EasyMesh, Hosts, UPnP, X_ZYXEL_EXT, Firewall, NetworkService, … |
| Remote_MGMT | X_ZYXEL_RemoteManagement (special: `DisableSshPasswordLogin` kept from current config) |
| User_Account | LoginCfg via `loginGrpObjRestore` @0x104a38: only groups 2/3, whitelisted account fields, `Page`/`Privilege` kept |
| *not in admin's list* | ManagementServer + DeviceInfo (TR-069_Client), SNMP, Time, Services, System_Info, QoS, Security (certificates); SoftwareModules always dropped |

So an admin restore **can** carry the F-1805 static-route payload (Routing) and the F-1806 IPv6 payload
(IP) and can enable LAN SSH (RemoteManagement), but cannot change the ACS/`DownloadScriptTR69` or the
supervisor group. Since an admin cannot compute the passphrase (needs the MRD master password unless absent),
the practical case is replaying the unit's own backup: an admin backup taken after F-1805 is a portable
"re-root" token that survives factory reset or firmware upgrade. It adds nothing an admin cannot already do
through F-701. **→ F-2206.** [L]

**ROM-D** `FUN_0011f6d8`: any session, POST `action=save` → `zcmdReqRomdSave` copies the live config (plain
JSON, unfiltered) to `/xnvfile/romd`. `zcmdDataModelInit` (`zcmd.c` ~7281) loads ROM-D whenever
`/xdata/zcfg_config.json` is missing, i.e. after a GUI/button factory reset; `/xnvfile` is not wiped by reset
(F-204). Any injected value (F-1805/F-1806) saved to ROM-D therefore **survives factory reset** until
`ROMD?action=clean`. **→ F-2207.** [L]

## 4. Certificate import (Q3)

`FUN_001160c0` → `FUN_00115b28`. CA: `system("openssl x509|pkcs7 … -in /var/local_cert -out /var/temp_cert.pem")`
— fixed paths only. Local cert: `FUN_00115468` rejects a `'` in the password and runs openssl through
`execute_command` (fork + `execlp`, **no shell**) with `-password "pass:'<pw>'"`. Certificates are written by
the back end as `/var/cert/<instance>/cert.{crt,key}` (`libzcfg_be` 12668–12745), never by name.
**No command injection, no traversal.** Defects: the quotes reach openssl literally, so any password-protected
PKCS#12/key import fails (functional bug); `&priv=` is `strncpy`'d without bound into a 24-byte stack buffer
(`local_420`), but the request line is capped at 0x400 bytes, so the overflow stays inside the following 1 KiB
scratch buffer and cannot reach the canary; the password is in the URL and printed to stdout (F-715); the
user's file name is stored unfiltered as `X_ZYXEL_Name` (stored-XSS candidate, F-704). **→ F-2208.** [C/G]

## 5. Other file handlers (Q4)

- **ZYEEACT** `FUN_0011ae5c` (any session, **GET**, so no `sessionkey`): `name` (≤ 32 bytes, raw URI, no URL
  decoding, no filtering) → `snprintf("zyeecmd new|del|start|stop %s")` → message 0x800000cf to **esmd** (root,
  eid 2), which runs it with `zos_formsys(0,…)` (argv split, no shell; `;` truncates, F-1701).
  `zyeecmd` then uses the name in shell commands:
  - `new` (`0x402390`, only needs the name not to exist): `system("cp -av /misc/modsw/tr157du/zyee/<name>/lxc.conf /var/lib/lxc/<name>/config")`
    after creating those directories → **shell command substitution in `name` runs as root**
    (no spaces or `/` usable; `$(…)`, `${IFS}` are). **→ F-2201.** [L]
  - `del` (`0x402248`, needs `stat(<base>/<name>)` to be a directory): `system("rm -rf /misc/modsw/tr157du/zyee/<name>")`
    → `../` in `name` deletes **any existing directory** as root (e.g. five `../` + `xdata` = `/data/xdata`,
    the whole config and logs; `/misc` → `/data/xdata/misc`). BusyBox refuses a final `..`, so the target
    must end in a real name. **→ F-2202.** [L]
  - The base directory exists (`S59zyee-init.sh` creates it); created directories persist in `/data/xdata/misc`.
    GUI cookie is `SameSite=Strict`; a `/UserLoginCheck` (Lax) session would make these GETs cross-site
    triggerable (guess).
- **DECT_Firmware_Upgrade / Phonebook Restore**: upload parked in `/var/DectFirmwareUpgrade` / `/var/phonebook.dat`
  (tmpfs, until reboot, no size cap); no consumer on this voice-less unit. **Wwan_Upgrade**: stub.
  **MultiLangSave**: JSON only, 64-byte `snprintf`, no file. `/debug-engdebug.cmd`: static page (page 07).
  Log export: unchanged from page 07 (second-order guess). **→ F-2210.** [C]

## 6. Multipart parser memory safety (Q5)

`cg_http_packet_parse_multipart` (stack: filename buf `-0x1210` 256 B, name buf `-0x1110` 256 B, read buffer
`-0x1010` 4104 B, canary `-0x8`):
- `memcpy` of name/filename is clamped to 0x100, but the terminating NUL is written at
  `buf[unclamped_len]`. Header lines live inside the 4 KiB read buffer, so the stray NUL lands inside that
  buffer (max offset −0x110), never past the canary: parser-state corruption only.
- `strstr(…,"name=") + 6` assumes a quote and can step one byte past a terminator (in-buffer over-read).
- `CSRFToken` header: `memcpy(…, value, 0x41)` regardless of length (heap over-read, value stays internal).
- Boundary matcher `FUN_00123928` resets without back-tracking (missed boundaries, functional).
None gives control-flow; see F-2209. The DoS aspect is F-2203: unauthenticated multipart bodies are written to
`/tmp` (RAM) without a cap, and the single-threaded loop blocks while a slow body is read. [C code / L impact]

---

## 7. Findings (also in findings.md)

| ID | Summary | Who | Conf. |
|---|---|---|---|
| F-2201 | `/cgi-bin/ZYEEACT?action=NEW?name=$(…)` → esmd → `zyeecmd new` → `system("cp … <name> …")` → root command execution | any session (GET) | likely |
| F-2202 | `ZYEEACT` `DEL` with `../` name → `rm -rf` of any existing directory as root | any session (GET) | likely |
| F-2203 | libclinkc writes multipart file parts to `/tmp` before authentication, no size cap; single-threaded server | unauth LAN | likely (DoS) |
| F-2204 | Firmware_Upgrade open to every account; header checks only, signature optional (F-602) → unsigned image flash | admin / user | confirmed code |
| F-2205 | Online upgrade: curl `SSL_VERIFYPEER=0`, ZIP unpacked to `/tmp` (BusyBox strips `../`) | WAN MITM + user click | confirmed code |
| F-2206 | Restore filter = page whitelist, whole subtrees: admin can restore Routing/IP/Cellular/RemoteMgmt (F-1805/1806 payloads), not ManagementServer/supervisor; integrity = per-device AES only | admin | likely |
| F-2207 | ROM-D save (any session) persists live config incl. payloads; loaded after factory reset | admin / user | likely |
| F-2208 | Cert import: no injection/traversal; password quoting bug; bounded `&priv=` stack overflow (no impact); filename stored unfiltered | any session | confirmed / guess (XSS) |
| F-2209 | Multipart parser: unclamped NUL index, `name=`+6 over-read, CSRFToken 0x41 over-read — contained in frame/heap, no control flow | unauth | confirmed code |
| F-2210 | DECT/Phonebook uploads parked in `/var`, Wwan stub, MultiLangSave no file; client filenames never reach a shell | any session | confirmed code |

## 8. Safe verification (proposal, not done)

1. **F-2201 chain without injection first.** With the existing root shell, watch `logread -f` / `ps` while
   sending `GET /cgi-bin/ZYEEACT?action=NEW?name=probe1` as admin: expect esmd's
   "ZCFG_MSG_FAKEROOT_COMMAND buf zyeecmd new probe1" syslog line and `/misc/modsw/tr157du/zyee/probe1` plus
   `/var/lib/lxc/probe1`. Undo: `?action=DEL?name=probe1` (or `rm -r` both directories). Only if wanted, a second
   probe whose name is a command substitution that creates one empty marker file; undo the same way plus
   deleting the marker. Do **not** test DEL with `../` (F-2202 is destructive; the code path is the same
   `del` routine, so confirming `probe1` deletion is enough).
2. **F-2203 without load.** Unauthenticated `POST /` with a multipart body holding a ~1 KiB file part, sent
   slowly; meanwhile `ls -l /tmp/file*` on the root shell shows the temp file (and zhttpd's stdout prints
   "file size = …"). It disappears on the next request. Never send large sizes.
3. (F-2207, read-only) confirm `/xnvfile/romd` is absent today (F-213) before any ROM-D test; a test save is
   undone with `POST /cgi-bin/ROMD?action=clean`.
