# 19 — TR-069 parsers: HTTP framing, SOAP/XML, RPC handlers, Inform content

Round 8 (2026-12-04). **Static analysis only** — no contact with the device, Odido's ACS or any other host.
Complements [15-tr069-gnss](15-tr069-gnss.md), which covered Download/Upload/ChangeDUState/LifeMote and the
connection-request listener's access rules. This page covers what page 15 left open: the HTTP client framing,
the XML/SOAP layer, the other RPCs, and what an Inform discloses.
Related: F-053, F-054, F-1501…F-1511.

Inputs: `decompiled/all/{ztr69,libztr69.so,libclinkc.so,libzcfg_fe_tr98.so}.c`, `decompiled/libzcfg_be.so.c`,
`firmware_fs/rootfs/bin/ztr69` (import list, strings), `artifacts/r2_data/p43_user_data/xdata/` (key names only).
Labels: **[C]** confirmed in code, **[L]** likely, **[G]** guess.

## 0. Which code actually runs

- `/bin/ztr69` contains its **own static copy** of the CWMP code (same functions as `libztr69.so`, symbols
  stripped). It links `libclinkc.so` (HTTP/XML) and `libexpat.so.1` dynamically, plus `libzcfg_fe_tr98.so`. [C]
- Addresses below are `libztr69.so` symbol addresses (readable names); the ztr69 copies are listed where they
  matter (e.g. `cwmp_http_request_post_with_auth` = ztr69 `FUN_0043a8a8`, `cwmp_rpc_handler_setpvalues` =
  `FUN_00466114`, `cwmp_rpc_get_method` = `FUN_00447394`, Inform builder = `FUN_00455818`,
  `cwmp_rpc_convert_TR181_Interface_value` = `FUN_004653f8`, redirect code = `FUN_0046b7f4`). [C]
- **Neither `ztr69` nor `libztr69.so` is built with stack protection** (0 references to `__stack_chk_fail` in
  either decompilation); `libclinkc.so` is (828 references). [C]
- This unit's config says `X_ZYXEL_DataModelSpec = "TR-098"`, so ztr69 runs in TR-098 mode (`gTr181mode = 0`,
  set in `cwmp_get_acsInfo`; anything other than "TR-098" selects TR-181). [C]
- Caution: the 4 Dec `/xdata` copy in `artifacts/r2_data` still shows `"EnableCWMP":true` (also in `.bak`),
  although page 09 records it was set to 0 that day. Either the copy predates the change or the change was not
  persisted — check read-only with the `grep -oE '"EnableCWMP":…'` line from page 15 §7. [C file content, G cause]

## 1. HTTP framing in the CWMP client (clinkc)

| Item | Where | Behaviour | Label |
|---|---|---|---|
| Status line / header lines | `cg_http_response_read` @0x12f48c, `cg_http_packet_read_headers` @0x122814, `cg_socket_readline` @0x1209fc | 1024-byte line buffer, bounded (`len-1`), rest of an over-long line discarded. No limit on the **number** of headers (memory only). | C |
| Content-Length | `cg_http_packet_read_body` @0x122cd4 | `int` length, `malloc(len+1)`, read loop bounded by len. Huge values → malloc failure; `INT_MAX` wraps to a negative size → malloc fails → read error. No overflow. | C |
| Chunked | `cg_http_packet_read_chunk` @0x122964 | chunk size parsed with `strtol(...,16)`, accepted only 1…29999; total body unbounded (memory DoS only). | C |
| No length | read_body | reads until close, unbounded (memory DoS only). | C |
| Set-Cookie / Set-Cookie2 | `cwmp_http_response_get_cookieset` @0x145f40 → `cg_http_cookie_header_parse` @0x132214 → `FUN_00131d84` | all copies `strncpy` into fixed 0xa94-byte slots, max 100 cookies; fields fit. `cwmp_http_request_set_cookieset` builds the Cookie header with `snprintf(buf,…,"%s; %s=%s",buf,…)` (source = destination: undefined behaviour, garbled cookie, bounded). | C |
| **WWW-Authenticate parsing** | `cg_http_auth_header_parse` @0x12c664 | `strcpy` of the header value (≤ ~1006 bytes) into a 512-byte stack buffer — spills into an unused 512-byte buffer, does not reach the canary. Then splits on `,` into `char *tok[32]` **without a bound**: token 33+ writes pointers over the string being parsed (and beyond); the second loop then dereferences/NUL-writes through corrupted pointers. Memory corruption from any 401 response; the canary is very hard to reach because the pointers themselves terminate the string. | C (bug) / L (effect: crash) |
| **Digest nonce copy** | `cg_http_request_generate_digestHeader` @0x12b6a4 | `strcpy(resp+0x48, nonce)`: 0x200-byte field inside the 0x2d0-byte response object (`cg_http_response_new` @0x12f038, `malloc(0x2d0)`). A nonce of ~1000 bytes overflows the **heap chunk by ~350 bytes** (content: printable, no `,`/NUL). Reached on the first 401 Digest challenge. | C |
| Digest header assembly | same | `snprintf(out,0x400,…)` of username/realm/nonce/uri then **`strcat`** of `", algorithm=…"` (≤63 B) and `", opaque=…"` (≤127 B) into the same 0x400 heap buffer → heap overflow of up to ~190 bytes when realm/nonce are long. | C |
| Basic downgrade | `cwmp_http_request_post_with_auth` @0x1449d0 | whatever scheme the server names is used; a fake ACS answering `401 WWW-Authenticate: Basic` receives the ACS username/password base64-encoded. No preference for Digest, no TLS check (F-1501). | C |
| 401 without WWW-Authenticate | same | `strcmp(NULL,"Basic")` → ztr69 segfault. | C |
| Redirects 302/307 | `cwmp_soapreq_post` @0x17591c | `Location` copied with `strncpy(...,0x100)`, parsed by `cwmp_parseurl` @0x147ae0 (input capped at 256 B, fields fit). **No redirect limit** (endless loop possible); **no `Location` → `strncpy(NULL)` segfault**; the ACS **username/password are copied to the redirect target** (any host, any scheme, so http + Basic gives clear text). | C |
| 405 | same | retries as `M-POST` with `01-SOAPACTION`; harmless. | C |

## 2. XML / SOAP layer

- Parser: **expat** via `cg_xml_parse` @0x133f8c (clinkc): only element and character-data handlers are set; no
  external-entity or parameter-entity handler → **no XXE**; expat 2.5.x has the billion-laughs amplification
  limits. [C handlers, L version]
- **No depth limit**: clinkc builds a node tree and frees it recursively (`cg_xml_node_delete` →
  `cg_xml_nodelist_delete` → …). A deeply nested body (hundreds of KB, body size is unbounded) can exhaust the
  stack → ztr69 crash. [L]
- XML parse failure is ignored in `cwmp_rpc_parse` @0x153728 (then the envelope lookup simply fails). [C]
- Envelope: `cwmp_rpc_get_soapelement` @0x15082c takes the prefix from the root element name (`strncpy` 0x1f)
  and the `xsd`/`xsi`/`cwmp` prefixes from `xmlns:` attributes (bounded). Header children looked up: `cwmp:ID`,
  `cwmp:HoldRequests`, `cwmp:SessionTimeout`. [C]
- Element lookup `cg_xml_nodelist_getbyname` matches by **substring** (`strstr`), so `XName` matches `Name`. Quirk,
  not a security bug. [C]
- **Empty elements give NULL strings** (`cg_string_getvalue` returns the unset pointer) and several readers pass
  them straight to `strcasecmp`: `cwmp:HoldRequests` (`cwmp_rpc_get_holdrequest` @0x152448),
  `NextLevel` (`cwmp_rpc_parse_getpnames` @0x1588a4), `NotificationChange`/`AccessListChange`
  (`cwmp_rpc_parse_setpattributes` @0x158d80) → segfault. `<Body/>` with no child is dereferenced at
  `cwmp_rpc_get_method` @0x1514bc (`cg_list_next` result used without a check). [C NULL source, L crash]
- `cwmp_rpc_get_method` compares `name + strlen(prefix) + 1` against the method table — reads past short names
  (heap over-read, no write). [C]

## 3. RPC by RPC

Methods offered (strings in `libztr69.so`): GetRPCMethods, Set/GetParameterValues, GetParameterNames,
Set/GetParameterAttributes, Add/DeleteObject, Reboot, Download, Upload, FactoryReset, ScheduleInform,
GetQueuedTransfers, GetAllQueuedTransfers, ChangeDUState, CancelTransfer, GetOptions, SetVouchers.
**No ScheduleDownload and no vendor `X_` RPCs.** [C]

| RPC | Parser / handler | Memory safety | Logic | Label |
|---|---|---|---|---|
| GetRPCMethods | `cwmp_rpc_parse_getmethods` | nothing parsed | — | C |
| SetParameterValues | `cwmp_rpc_parse_setpvalues` @0x1577d4, `cwmp_rpc_handler_setpvalues` @0x17023c | Name `strncpy` 0x100 into 0x118 records; Value `malloc(strlen+1)` (any length); `xsi:type` kept as pointer. **TR-181 mode only:** `cwmp_rpc_convert_TR181_Interface_value` @0x16f520 does `strcpy(char[1031], Value)` for any name ending in `.Interface`, `.LowerLayers`, `.LowerLayer`, `.HigherLayer`, `.AssociatedDevice`, `.X_ZYXEL_Active(V6)DefaultGateway` (and a few fixed names) **before** any validation → **stack overflow, no canary**, then `strcat`s into a 1032-byte buffer. Values are XML text (no NUL, valid UTF-8, no control bytes), so overwrite bytes are constrained. Not reached on this unit while DataModelSpec is TR-098; `X_ZYXEL_DataModelSpec` is validated by `beTr69ConfigValidation` (libzcfg_be), suggesting it is settable. | Writability enforced in the zcfg layer (`-13` → fault 9008 in `cwmp_cm_set_value` / `cwmp_cm_set_value_tr98` @0x1871ec); objects with attr 0x80 are skipped in TR-181 mode. No extra TR-069-specific deny list → anything the data model marks writable is writable, incl. objects the web UI hides (see page 15 path 4). | C (bug), L (reachability) |
| — TR-098 object handler | `oneConnectExtObjSet` @0x1819bc (libzcfg_fe_tr98) for `InternetGatewayDevice.LANDevice.i.Hosts.Host.i.X_ZYXEL_EXT` | `L2DevCtrl_FWURL` (≤0x1ff, must start with an http/https/ftp-like prefix) only has `(`/`)` escaped, then `snprintf("/usr/sbin/zy1905App 9 %s %d %d %s", …, url)` → `oneConnectCommand` (libzcfg_be @0x15afb8) → **`system()` as root**. Needs a host entry flagged as a OneConnect/EasyMesh extender with an AL-MAC in the 1905 database, and `L2DevCtrl_FWUpgrade/FWDownload` set. | command injection | C (code), L (reachable only with a Zyxel extender attached) |
| GetParameterValues | `cwmp_rpc_parse_getpvalues`, `cwmp_rpc_handler_getpvalues` @0x17083c | names `strncpy` 0x100; in TR-181 mode the same convert function runs on stored values (`param_1=1`, prefixes `Device.` → can grow past 1032 via `strcat`). | Passwords (attr 0x1000) return "" — **except Wi-Fi `PreSharedKey`/`KeyPassphrase` when `TR069_FEATURE_Flag & 2`** (`show_password_parameter` @0x17f358, `FUN_00189010`). | C |
| GetParameterNames | `cwmp_rpc_parse_getpnames` @0x1588a4 | bounded. **`NextLevel=true` is ignored** (only a numeric non-zero sets it), so "true" returns the whole subtree; empty NextLevel → NULL crash. | functional bug | C |
| SetParameterAttributes | `cwmp_rpc_parse_setpattributes` @0x158d80 → `cwmp_cm_set_batch_attrs` | bounded; `Notification` = `atoi` truncated to a byte, range not checked here; **AccessList is not parsed at all**. Empty elements → NULL crash. | ACS can put any readable parameter on Active/Passive notify → it rides on every Inform (see §4). Range/forced-notify checks in `cwmp_cm_set_batch_attrs` not audited. | C / G |
| GetParameterAttributes | `cwmp_rpc_parse_getpattributes` | bounded | — | C |
| AddObject / DeleteObject | `cwmp_rpc_parse_addobject/deleteobject` (malloc 0x122, `strncpy` 0x100 + 0x20 key) → `cwmp_cm_add/delete`; path split by `cwmp_cm_parse_fullpath` @0x179790 (rejects >0x100) | bounded; with no `.` in a name the backward scan stops at the preceding zero byte (1-byte over-read, no write). | `zcfgFeReqSend(0xbcd,…)` after success. | C |
| ScheduleInform | `cwmp_rpc_parse_scheduleinform`, handler copies 0x24 bytes | bounded; DelaySeconds `atoi`, sign not checked | — | C |
| Reboot / FactoryReset | flags only | — | FactoryReset re-enables CWMP/APN/FOTA (page 15 path 8) | C |
| CancelTransfer, GetOptions, SetVouchers | stubs | return 9000 | — | C |
| GetQueuedTransfers / GetAllQueued | `cwmp_rpc_elem_getallqueue_resp_create` | `strcpy` of stored CommandKey/URL fields into 0x180 records sized for them (fields were `strncpy`'d at parse time) | — | L |
| Fault (from ACS) | `cwmp_rpc_parse_fault` | keeps pointers into the XML tree | possible stale pointer if tree freed first — not checked | G |

## 4. What every Inform sends (`cwmp_rpc_elem_inform_create` @0x169168, `FUN_0015f940` = `cwmp_rpc_fill_informvaluestuct`)

| Part | Content (TR-098 mode, this unit) | Personal / identifying? |
|---|---|---|
| URL of the session | ACS URL with `rid=<IMSI>` (F-053) | **IMSI** (subscriber identity) on every session |
| DeviceId | Manufacturer, OUI, ProductClass, **SerialNumber** | per-unit identifier |
| Event, MaxEnvelopes, CurrentTime, RetryCount | event codes (BOOT, PERIODIC, VALUE CHANGE, …), time from `/tmp/sntp.dat` | no |
| ParameterList (fixed) | `InternetGatewayDevice.DeviceSummary`, `DeviceInfo.SpecVersion`, `.HardwareVersion`, `.SoftwareVersion`, `.ProvisioningCode`, `ManagementServer.ConnectionRequestURL`, `ManagementServer.ParameterKey`, WAN `ExternalIPAddress` (path from `tr98WanIPName`) | **WAN IP** (carrier-NAT); ConnectionRequestURL reveals the management IP **and the secret random path** |
| TR-181 mode adds | `Device.RootDataModelVersion`, `ManagementServer.AliasBasedAddressing`, IPv4 or IPv6 WAN address | as above |
| VALUE CHANGE extras | every parameter whose notification attribute is set and changed (`gTR069CB+0xf38` list) | whatever the ACS chose to watch |

Not in the default Inform: Wi-Fi client lists, LAN MACs, host names, IMEI/ICCID, location. But the ACS can read
all of them at any time with GetParameterValues (`Hosts.Host.*` incl. MAC/HostName, WLAN AssociatedDevice, cellular
IMEI/IMSI/ICCID, Wi-Fi PSK if feature bit 2 is set), or subscribe to them so they arrive with Informs; and Upload
of the config file gives everything (F-1507). Default notify attributes were not found in `/xdata`
(`zcfg_tr98_map.json` attrs are internal flags, not notify settings). [C list, L defaults]

## 5. Ranking — ACS-reachable memory-safety bugs

Precondition for all: an attacker can answer as the ACS (no certificate check, F-1501) while CWMP is enabled.

| Rank | Bug | Primitive | Mitigations | Label |
|---|---|---|---|---|
| 1 | `cwmp_rpc_convert_TR181_Interface_value` `strcpy` of SPV value into 1031-byte stack buffer | linear stack overflow, unbounded length, **no canary**; on aarch64 overflow from a callee's locals reaches the caller's saved FP/LR | needs TR-181 mode (this unit: TR-098; one SPV of `X_ZYXEL_DataModelSpec` + reload likely flips it); bytes limited to XML-legal UTF-8, no NUL; ASLR | C bug / L reach |
| 2 | Digest `nonce` `strcpy` into 0x200 field of the 0x2d0 response object (libclinkc) | heap overflow ~350 B past the chunk, printable bytes | first 401 of any session; glibc/musl heap checks | C |
| 3 | Digest header `strcat` of algorithm/opaque after a full 0x400 `snprintf` | heap overflow ≤ ~190 B | same | C |
| 4 | `cg_http_auth_header_parse` unbounded `tok[32]` | self-corrupting pointer writes + NUL writes through corrupted pointers | canary present, pointer bytes stop the string early | C bug / L crash |
| 5 | NULL derefs: 401 without `WWW-Authenticate`; 30x without `Location`; empty `HoldRequests`/`NextLevel`/`NotificationChange`/`AccessListChange`; empty `<Body/>` | ztr69 crash (DoS of management) | — | C/L |
| 6 | Deep XML nesting, unbounded body/headers, endless redirects | stack/memory exhaustion, hang | — | L |

Same-session alternatives already give root without memory bugs (page 15: script Download, LifeMote, ROM-D),
so these matter mainly if Zyxel fixes those paths, and for the **connection-request listener** (TCP 7547,
management network only): `cg_http_request_check_digest_auth` @0x12cee8 also does `strcpy(digest+0x10, nonce)`
into a 0x290-byte `malloc` (field 0x200) **before** the password is verified, once the request path matches
`ConnectionRequestURL` (which every Inform discloses) — a pre-authentication heap overflow for anyone who saw one
Inform. [C code, L reachability]

## 6. Fixes (vendor)

Bound every copy in clinkc auth code (`strlcpy`/length checks for nonce, header value, token count); refuse
Basic unless configured; cap redirects and drop credentials across hosts; check NULL from `cg_string_getvalue`;
add an XML depth limit and body size cap; replace the `strcpy`/`strcat` in
`cwmp_rpc_convert_TR181_Interface_value` with length-checked code; build ztr69 with `-fstack-protector-strong`;
quote/validate `L2DevCtrl_FWURL` or use `execve`; honour `NextLevel=true`.
