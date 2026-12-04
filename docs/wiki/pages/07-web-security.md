# 07 — Web security: zhttpd, sessions, privilege gating, command sinks

Firmware V1.00(ACJG.1)NR53_b17D0430. **Static analysis only** (decompiled code, rootfs, the owner's own config dump);
nothing here was sent to a device. Answers Q-008. Findings F-701 … F-716 (ledger IDs proposed by this page).

Evidence files:
- `decompiled/zhttpd_full.c`, `decompiled/zhttpd_rest_full.c` — new full exports (Ghidra 12.2, functions also created
  at every code pointer in `.data`, so the URL handlers that were missing from `zhttpd.c` are now present).
  Ghidra adds 0x100000 to zhttpd file addresses (table entry `0x5e018` → handler `FUN_0012xxxx`).
- `decompiled/libzcfg_fe_dal.so.c`, `decompiled/libzcfg_be.so.c`, `decompiled/libzyutil.so.c`.
- URL table: zhttpd `.data` 0x5e010–0x5e5a8, `{char *path, handler}` pairs, matched with `strstr()` in table order.
- Live config: `artifacts/r2_data/p43_user_data/xdata/zcfg_config.json` (`X_ZYXEL_GUI_CUSTOMIZATION`, `LoginCfg`).

Confidence: **confirmed** = read in decompiled code/config; **likely** = code path read, behaviour not tested;
**guess** = plausible, not traced end to end.

---

## 1. Request handling and the auth check

**Which function is live.** `zhttpd` opens its HTTP and HTTPS servers in `FUN_001355e0` and registers the GOT pointer
at 0x5deb0 as listener, which relocates to **`FUN_00114770`**. The other request function `FUN_00113ef4` (the one with
`/init`, `/debugInit`, `DebugLogin`, `/logout`, port-mirror and the per-URL privilege check) has **no reference** in
the binary (no call, no relocation) — it is dead code in this build. [confirmed]

**Auth rule in `FUN_00114770`:**
1. If the URI contains the substring `/cgi-bin` → `FUN_00131c60()` (session check, below) must return `Success`;
   otherwise a JSON error (401 / 504 "Timeout" / 500) is sent and nothing is dispatched.
2. Walk the URL table; the first entry whose string occurs anywhere in the URI wins.
3. If that URI contains `cgi-bin` (and is not `/cgi-bin/UserLoginCheck`) **and** the method is POST, PUT or DELETE,
   the query parameter `sessionkey` must match the session (`FUN_0012d674`), else 403.
4. Everything without `/cgi-bin` in the URI is served **without any authentication**.

Because all privileged table entries contain `/cgi-bin/` and the login entries come first in the table, a
substring trick does not reach a privileged handler without a session. [confirmed]

**No per-URL privilege check.** The only per-URL check (`FUN_001344dc`) is a stub that always returns 1, and it is
only called from the dead `FUN_00113ef4` anyway. Any logged-in account — supervisor, admin or user level — may call
every `/cgi-bin/*` handler (backup/restore, firmware upgrade, ROM-D, certificates, log export…). [confirmed]

### 1.1 Endpoints reachable without a session

| Path (table order) | Handler | What it does / returns | Notes |
|---|---|---|---|
| `/UserLoginCheck` | `FUN_00113384` | Second login API: JSON `Input_Account`/`Input_Passwd` (base64). On success creates a session, `Set-Cookie: Session=…; HttpOnly` and a `sessionkey`. | **No lockout** (F-703), no RSA/AES wrapping, cookie lacks `Secure`/`SameSite`. |
| `/UserLogin` | `FUN_00132658` (`zHttpUserLoginHandle`) | Normal GUI login (AES/RSA-wrapped body, `FUN_0010e960`). Returns `sessionkey`, `loginLevel`, cookie `Session=…; path=/; HttpOnly; Secure; SameSite=Strict`. | Lockout via `FUN_00131c60` → `FUN_00130a6c`/`FUN_00130934`. |
| `/getRSAPublickKey` | `FUN_0012f558` | Contents of `/var/public_key.pem` (≤1 KiB), or an empty key when the request came in on the HTTPS port or encryption is toggled off (SIGUSR2 flips the flag in `FUN_00135740`). | Public key only. |
| `/getWebGuiFlag` | `FUN_0012e60c` | Static GUI feature flags (showLAN5, supportSms, hide802_1x …). | Low. |
| `/getCustomizationData` | `FUN_0012da04` | `X_ZYXEL_GUI_CUSTOMIZATION` flags incl. `BlockSpecialChar`/`BlockChar`/`AllowCharList` (the input filter is enforced only by the browser, F-704). | Low. |
| `/getBasicInformation` | `FUN_0012b1c8` | ModelName, SoftwareVersion, languages, RememberPassword setting, RemoAddr_Type. | Fingerprinting. |
| `/getCellularBasicInformation` | `FUN_0012b4f8` | **IMEI**, cell ID, LAC/TAC, PCI, bands, RSRP/RSRQ/SINR, roaming, module firmware, NSA/5G info. | Per-unit identifier pre-auth (F-702). |
| `/getAppSupportInformation` | `FUN_0012bda0` | App capability flags, ProductSeries. | Low. |
| `/getDefaultInformation` | `FUN_0012f248` | Per request: `mkdir`/`tar -zxf /etc/sysconfig.tar.gz`/`rm -rf` via `system()`, then returns default LAN IP and `DefaultPassword` of account [2,1] from `zcfg_predef.json`. In this firmware the predef file has no `DefaultPassword`, so only the LAN IP comes back. | Design flaw; fork+tar per unauthenticated request (F-708). |
| `/DevInfo_Get` | `FUN_0012a8f0` | FW version, MAC, Wi-Fi country, both SSIDs, both security modes, **serial number** (`zyUtilIGetSerialNumber`). | F-702. `/cgi-bin/DevInfo_Get` (exempted only in the dead handler) needs a session. |
| `/deviceInfo.page` | `FUN_001294ac` | Same data as an HTML table (FW, MAC, SSIDs, security, serial). | F-702. |
| `/debug-engdebug.cmd` | `FUN_00129038` | Static legacy "port mirror / voice.log" HTML page; its buttons call `/cgi-bin/…`, which need a session. | Page only. `/debugInit`, `DebugLogin` exist only in the dead handler. |
| `/tagRestoreDefaultFlag` | `FUN_0012d944` | `system("echo true > /tmp/tagRestoreDefaultFlag")`. zcmd then skips the forced config sync on the next reboot and, on the next firmware upgrade, wipes `/xdata`, `/xlog`, `/var/log` and resets ZyEE (`zcmd.c` ~6008, ~24582). | Pre-auth, CSRF-able from any web page (F-709). |
| `/tagRomdBackupFlag` | `FUN_0012d884` | `system("echo true > /tmp/tagRomdBackupFlag")`; read by `zycfgfilter` when a backup is made. | Effect on backup content: guess. |
| `/CheckSfpLinkUp` | `FUN_00134584` | Constant `SfpLinkUp:false`. | — |
| `/familysafety` | `FUN_001298b8` | Static "page is blocked" HTML. | — |
| `/` (catch-all, last) | `FUN_00128a0c` | Static file server for the GUI. | — |

Requiring a session (contain `/cgi-bin`): `/cgi-bin/PasswordReset` (`FUN_0013345c`, forced first-login password
change; writes `Password` straight into the account object with `zcfgFeObjJsonBlockedSet`, no criteria check, only
while the session has the "must change default password" flag), `/cgi-bin/QuickStartTimeZone|Internet|Finish`
(`FUN_001337dc`, `FUN_00133f7c`, `FUN_001342cc`), and everything else under `/cgi-bin/`.

## 2. Sessions, sessionkey, CSRF, timeout

| Item | How | Evidence | Conf. |
|---|---|---|---|
| Session ID (cookie `Session`) | 32 chars from `[a-zA-Z0-9]`, OpenSSL `RAND_bytes` (pool additionally seeded with 10 bytes of `/dev/urandom`), `byte % 62` (small modulo bias, ≈190 bits). Fallback `srand(time)`+`rand()` only if `RAND_bytes` fails. | `FUN_0010f980`, called from `addLoginEntry` `FUN_001316ec` | confirmed |
| `sessionkey` | 15 digits from `"123456789"` via `RAND_bytes` (`byte % 9`) → ~47.5 bits, parsed with `strtoll`. Regenerated on **every** POST/PUT/DELETE response (`FUN_0013492c` → `FUN_0012d454`), so it acts as a rotating anti-CSRF token. Same time-seeded fallback. | `FUN_0010f6fc` | confirmed |
| Session binding | Session list entry matched on client IP + connection address field + username + cookie; writes also need the sessionkey. | `FUN_00131600`, `FUN_0012d674`, `FUN_001311f8` | confirmed |
| CSRF | POST/PUT/DELETE: sessionkey required. GET: only the cookie; `/UserLogin` cookie is `SameSite=Strict`, but `/UserLoginCheck` sets a cookie without `SameSite` (browser default Lax). Some GET handlers change state (e.g. `/cgi-bin/Log?action=DEL_LOG`, `FUN_0011fddc`). Pre-auth state changes (`/tagRestoreDefaultFlag`) need no cookie at all. | above | confirmed (code) |
| Idle timeout | Per account `AccountIdleTime` (seconds) arms a timer (`FUN_00130178`); expiry sets flag +0xa9, next request returns "Timeout" and frees the session (`FUN_001311f8`). Reset on every authenticated request. Live config: supervisor group 300 s and 600 s (two accounts), admin 300 s. | `FUN_00130178`, `FUN_0013027c` | confirmed |
| Lockout | `AccountRetryTime`/`AccountLockTime` counted in `FUN_00130a6c`, enforced in `FUN_00130934` — only inside `FUN_00131c60`, i.e. `/UserLogin`. **`/UserLoginCheck` never calls either.** | `FUN_00113384` | confirmed |
| Password comparison | `zyUtilAuthUserAccount()` is a stub that returns 1, so both login paths end in `strcmp(stored "Password", base64-decoded input)`. With `SHA512_password:true` the input is compared directly to the stored value too. The web password check is therefore a comparison against the config value as stored (see 04-config-crypto for how it is stored). | `FUN_00131910`, `libzyutil.so.c` `zyUtilAuthUserAccount` | confirmed |
| Global "current session" | Current username/session ID live in process globals (`PTR_DAT_0015def8`, `PTR_DAT_0015dee0`) written on every request. Possible cross-request mix-up if requests are handled concurrently. | `FUN_00131c60`, `FUN_001306a0` | guess |

## 3. Privilege gating in `zcfgFeDalHandler` (`/cgi-bin/DAL?oid=`)

`zhttpd` adds `DAL_LOGIN_LEVEL` (`high`/`medium`/`low`) and `DAL_LOGIN_USERNAME` to the request JSON
(`insertLoginUserInfo`; `json_object_object_add` overwrites a client-supplied value, so it cannot be spoofed). The
level comes from the account's group index: group 1 = `high` (supervisor), 2 = `medium` (admin), 3 = `low`.

`zcfgFeDalHandler` (`libzcfg_fe_dal.so.c` @0x1340f4) then decides:
- `high` → everything allowed.
- `medium` → allowed **unless** `(oid, method)` is in `denyHandlerMedium` (`authorizeDalHandlerByDenyApiList`,
  `strcmp` on oid, `strstr` on method).
- any other value → `-20` (denied). So user-level accounts get no DAL at all.
- **missing** `DAL_LOGIN_LEVEL` → allowed as if `high` (only matters for callers that do not insert it; zhttpd and
  zhttpd_rest always do).

**The page column of the DAL table is not used by the web path at all.** Empty page names (PINGTEST, IPERFTEST,
login_privilege, ZYDUACT, ZYEUACT, cellwan_sms, dev_sec_cert, QUICKSTART …) only matter in `zyshPrivilege()` (CLI),
where a handler is listed only if its page is non-empty and in the user's `Page` list (or level is high). The GUI menu
(`/cgi-bin/MenuList`) uses the page list for display only.

`denyHandlerMedium` (admin cannot): write wan, tr69, ethwanlan, dns, email_ntfy, sp_mgmt_srv, cellwan_psru,
**cellwan_sms**, **login_privilege**; anything at all on static_route, custom_dhcp, dns_route, rip, intf_group,
vlan_group, firewall_proto, firewall_acl, wmm, time, trust_domain_passthru, sp_trust_domain, zconsole, URL_filter,
URL_WhiteList, scheduler, **dev_sec_cert**, cellwan, cellwan_mapn, cellwan_band, cellwan_plmn, cellwan_mgmt,
periodic_FOTA_config, **ZYDUACT**, **ZYEUACT**. Not denied for admin: ddns (hence the root trick, F-033), PINGTEST,
IPERFTEST, user_account, snmp, logset, NAT, wlan …

**Can an admin reach supervisor-only functions? Yes, by two routes:**
1. **Generic object API, no level check** (F-701). Any `/cgi-bin/` URI that matches no specific table entry falls to
   the `/cgi-bin/` catch-all `FUN_0012458c` (`zHttpRESTfulHandle`). With `oid=RDM_OID_<name>` (any of the 626 names
   in `oidDictionary`) and `iid=[…]` it calls `zcfgFeObjJsonGet/Set/Add/Del` directly — **no `DAL_LOGIN_LEVEL`, no deny
   list, no DAL validation**. Only the account objects (`RDM_OID_ZY_LOG_CFG_GP` 0x24448 / `_GP_ACCOUNT` 0x244f8) are
   special-cased in `FUN_001277f8` (medium cannot touch group 1, passwords masked for medium/low; low only its own
   iid). Everything the deny list protects (cellular, TR-069 management server, ZyEE objects, certificates, firewall)
   is readable and writable as raw objects by any logged-in level. [confirmed: code; not tested]
2. The `/cgi-bin/DAL` GET path with `oid=RDM_OID_*` goes to `zcfgFeDalQueryRdmObjHandler`, which *is* whitelisted (5
   objects: IP iface, DevSecCert, VLAN group, bridging, bridge filter) — not an issue.

The method `DEFAULT` is accepted by zhttpd and is not in any deny string, so it passes the medium check for every
oid; no DAL handler acts on `DEFAULT`, so this has no effect today. [confirmed]

## 4. Server-side input filtering (corrects F-034)

`FUN_001242f4` → `FUN_0010fea0` → `FUN_0010fba8` runs on DAL and raw-object bodies. It reads `BlockSpecialChar`,
`BlockChar` (live value blocks the shell metacharacters double quote, backtick, single quote, `<>^$|&;`) and
`AllowCharList` from `X_ZYXEL_GUI_CUSTOMIZATION`, **but never uses them**: `FUN_0010fba8` only acts on the
`(oid, field)` pairs listed in the tables at 0x5e5e8 / 0x5e6a8, and for all of them except
`user_account.Username` / `RDM_OID_ZY_LOG_CFG_GP_ACCOUNT.Username` (strip `/`) the character list is NULL. Net
effect: **no server-side character filtering**; `BlockChar` is only sent to the browser by `/getCustomizationData`.
The `&amp;`/`&lt;` table at 0x5e780 is for output. Newline, `$`, backtick, `;` all reach the back end. [confirmed]

## 5. Command-injection sinks (verdicts)

No payloads here; flaw class and location only.

| Sink | Reached from | Filtering on the way | Verdict |
|---|---|---|---|
| **DDNS** `beDynamicDnsStart` → cron file | DAL `ddns` (admin) | none | **Exploited** (F-033) |
| **SMS send** `zcfgFeDalCellWanSmsAdd` (`libzcfg_fe_dal` @0x153a5c): `smscmd send "%s" "%s"` (To, Content) and `smscmd sendpdu %s …` (To unquoted) via `system()` | DAL `cellwan_sms` POST | none (no escaping; content only hex-checked on the PDU path) | **Exploitable in code** for a supervisor session; admin blocked by deny list. Also `smscmd update/del "%s"` in Edit/Delete. [confirmed code, not tested] |
| **Traceroute** `beTraceRtDiagSet` (`libzcfg_be` @0x147708): host and interface pasted unquoted into `traceroute … &` | DAL `PINGTEST` (admin) / raw `RDM_OID_…TRACE…` object | DAL: `invalidCharFilter` (cuts at `;&|`) + `DomainFilter` regex / IP filters → **blocked**. Raw object path and TR-069: **no host validation** in the back end (`beIpPingDiagConfigValidation` checks state and interface only) | DAL: not exploitable. Raw-object/TR-069: **likely** |
| **Ping** `beIpPingDiagSet` @0x1466e0 (`-s %d -c %d … %s >%s&`) | DAL `PINGTEST` / raw IPPing object | same as traceroute | DAL: not. Raw: **likely** |
| **Iperf** `zcfgFeDalIpDiagIperfEdit` puts `iperf3 -c <host>` into the IPPing `Host` field | DAL `IPERFTEST` | `invalidCharFilter` + `DomainFilter`/IP filters | not via DAL; raw path as ping: likely |
| **nslookup** `beDnsDiagSet` @0x14bc08: `nslookup -h %s [-s %s] …` unquoted | DAL (pingtest family) / raw DNS-diag object | DAL: same filters; back end: none | DAL: not. Raw: **likely** |
| **User account** `beCreateAccountData` @0x130cd8, boot path `FUN_0012fa20`, `/etc/passwd` writer `FUN_00130628` | DAL `user_account` (admin), `/cgi-bin/PasswordReset`, raw account object | `setBackslashInsert`/`zyUtilBackslashInForEcho` escapes `" $ \ `` ` ``; all uses are inside double quotes → **no shell injection**. Newline and `:` are not filtered (only `/` stripped from Username; `passwdCriteria` only checks length/classes) | Shell: not. **Line injection** into `chpasswd` input (extra `user:password` line, e.g. for `root`) and into `/etc/passwd` (extra fields/lines): **likely** |
| **SNMP community** `rocommunity %s` written to snmpd.conf (`libzcfg_be` ~86009); `beSNMPConfigValidation` is an empty stub | DAL `snmp` (admin) / raw object | none | Config-line injection possible, but net-snmp here has no `extend`/`exec`/`pass` → **not exploitable for code execution** (guess for other side effects) |
| **Syslog server / format** `FUN_00182734` writes `template t_tem {%s};` and `udp("%s" port(%d) …)` into the syslog-ng config | DAL `logset` (admin; `RemoteLogFormat` also on zhttpd's field table) / raw `RDM_OID_LOG_SETTING` | none found in DAL or back end | syslog-ng config injection; `libafprog.so` (program() destination) is shipped → **likely** command execution as the syslog-ng user |
| **ZyEE** `zcfgFeDalDUActionSet` builds `zyeecmd notify %s -m "install …"` with `strcat` of user fields; back end `zyeecmd new %s -s`, `start %s` (`beZyeeConfConfigLoad` @0x1a23f8) unquoted | DAL `ZYDUACT`/`ZYEUACT` (supervisor only) / raw ZyEE objects (any level) | none | **Likely** (supervisor via DAL; admin via raw objects) |
| **Certificate import** `FUN_001160c0` | `/cgi-bin/Certificates?action=import_local|import_ca` (any session) | `mv %s /var/local_cert` uses the server-side temp file name from libclinkc, not the user's filename | **Not** exploitable as seen. Side note: the private-key password is printed to stdout ("find private key password %s"). |
| Log export `FUN_0011fddc` | `/cgi-bin/Log?action=…&oid=RDM_OID_LOG_CLASSIFY` | file name comes from the log-classify object, pasted into `touch`/`chmod`/`tail`/`cp` | second-order via raw object write: guess |

Other code-quality issues seen on the way:
- Format string: the account username is used as the format of `snprintf` in `addLoginEntry` `FUN_001316ec` and in
  `zHttpUserLoginHandle` (`local_108+0x40`). Admin can create usernames (only `/` stripped) → crash or memory read at
  that user's login. [confirmed code; impact guess]
- `/cgi-bin/PasswordReset` dereferences the session pointer without a NULL check (crash only). [confirmed]
- `beConfigBoot` (`FUN_0012fa20`): if the admin password placeholder is set and MRD holds no password, a constant
  default compiled into `libzcfg_be.so` (`DAT_001f3e00`) is used. Value not reproduced here. [confirmed]

## 6. REST API (`zhttpd_rest`, port 20443)

Listener `FUN_00406ef0` (`zHttpRequestReceived_RESTfulAPI`). URIs `/api/v1/<route>`; every route except `UserLogin`
needs the session check (`FUN_0040be38`, same model as zhttpd) **and** a valid `sessionkey` (`FUN_00406d18`). Cookie:
`Session=…; path=/; HttpOnly; SameSite=Strict` (no `Secure`). [confirmed]

Routes (table at 0x4365e0): UserLogin, UserLogout, MethodList, Reboot, MeshReboot, MeshResetAllSetting, UserUpdate,
APPUICustomization, `TR181/Value/`, `TR181/Value/MultiObjects`, `TR181/SupportedDM/`, PowerLog, Ethwan, SMS, DAL.
- `TR181/Value` is limited by `/etc/zcfg_REST_API_schema.json`: 27 objects (Cellular, DeviceInfo, Hosts, IP incl.
  `IP.Diagnostics.Download/UploadDiagnostics`, WiFi, ParentalControl, OneConnect, TUTK CloudAgent, `X_ZYXEL_EXT`
  incl. FwUpgrade/SpeedTest, LedSaving, PwrMonitor…), 87 writable and 85 read-only parameters. This is much tighter
  than zhttpd's unrestricted raw-object handler. [confirmed]
- `DAL` route calls `insertLoginUserInfo` + `zcfgFeDalHandler` → same deny-list model as the GUI. [confirmed]
- Who may reach 20443 (LAN only or WAN) is set by RemoteManagement config: not checked here.

## 7. Open points (lab tests on the owner's unit, with agreement)
- Confirm F-701 (raw object write as admin) on a harmless object first.
- Confirm `/UserLoginCheck` has no lockout (bounded number of attempts).
- Whether `chpasswd` line injection changes another account's password and whether dropbear accepts it.
- syslog-ng: which user runs it; whether the injected config is accepted by `syslog-ng --syntax-only`.
- Does the ACS (TR-069) path reach the diagnostics sinks (would combine with F-054).
