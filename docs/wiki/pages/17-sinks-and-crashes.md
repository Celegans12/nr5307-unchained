# Command sinks behind the raw-object API, and the zhttpd crashes (Q-019, Q-020)

Static analysis only (round 5, 4 Dec 2026). No device contact. Answers Q-019 (crash root causes) and Q-020 (system/popen
sinks reachable through the raw-object API, F-701). No payloads: flaw class and location only.
Addresses: Ghidra base 0x100000 for zhttpd / libzcfg_be / libzos; core offsets are file offsets as printed by
`artifacts/r3_verify/crash.py`. Struct offsets were mapped to TR-181 parameter names with `/etc/zcfg_schema.tar.gz`
(see section 4) and checked against the nslookup code (HostName +0x11c, DNSServer +0x21d, Timeout +0x320,
NumberOfRepetitions +0x324: all match).

## 1. How the three "run a command" helpers really work

| Helper | Where | What it does | Characters that matter |
|---|---|---|---|
| `zos_formsys(flag, fmt, …)` with **flag = 1** | libzos @0x1023d4 | `vsnprintf` into 1 KiB, then **`system()`** = `/bin/sh -c` | **All shell metacharacters** (`; \| & $() `` ` `` > <` newline, quotes) |
| `zos_formsys(flag, fmt, …)` with **flag = 0** | same | Own parser, then `fork` + `execvp(argv[0], argv)`. No shell | see below |
| `zos_formsys_cmd(cmd)` | libzos @0x10294c | doubles every `%` in `cmd`, then **`system()`** | all shell metacharacters (0 callers in libzcfg_be) |
| `zcfg_system(cmd)` | libzcfg_be @0x1abdb8 | split on spaces, `"…"` groups a token, last token `&` = background; `execvp`. No shell, no redirect | space, `"` (argument injection only) |

The first argument of `zos_formsys` is a "use the shell" flag. libzcfg_be has **54 calls with flag 1** (shell) and
94 with flag 0. [confirmed, decompiled libzos + call-site count]

Parser for flag 0 (`checkRedirect` @0x101f20, `runDup2` @0x102088, loop in `zos_formsys`):
- `>`: the **first** `>` in the whole string is a redirect if the character before it is a space (stdout), `&`
  (stdout+stderr) or `0`–`2` (that fd). Everything after it (leading spaces skipped, a trailing `&` = background,
  `2>&1` removed) is the file name, opened `O_RDWR|O_CREAT` **without `O_TRUNC`**; the command is cut at the `>`.
  A user value that contains ` >` before the code's own `>…` therefore takes over the redirect target, but the file
  name then also contains the rest of the command line, so this is a limited file create/overwrite. [confirmed code]
- `;` and `|`: end the current token **and stop parsing**; everything after them is dropped (explains F-910: the
  device ran `nslookup -h example.com` only). [confirmed code, matches the live result]
- space: token separator → **argument/option injection** into the called program. `"` groups a token.
  `&` at the end = run in background.
- `$( )`, backticks, `<`, `*`, newline, single quote: literal (no shell). [confirmed]
- **`%` is dangerous in both modes**: 82 call sites build the command with `zos_spk`/`snprintf` first and then pass
  the finished buffer **as the format string** (`zos_formsys(0|1, buf)`). A `%` in a user value is then interpreted by
  musl `vsnprintf` (which supports `%n`) against uninitialised varargs → crash of zcmd at least. [confirmed code;
  impact guess]

## 2. Sinks with user strings that go to a shell (Q-020)

Method: all 608 `system`, 24 `popen` and 54 `zos_formsys(1,…)` sites in libzcfg_be were paired with the
`snprintf`/`zos_spk` that builds their argument (script `r5_sinks/walk.py` in the session scratchpad); 326 pairs with
`%s`; the ones fed by writable TR-181 strings were followed by hand. `zcfg_system` (304) and `zos_formsys(0,…)` sites
are excluded: no shell. All of these run in **zcmd** (the back end). Every write goes through zhttpd's catch-all with no
level check and no character filtering (F-701, F-704), and the back-end `…Validation` functions for these objects are
empty stubs or check only "not empty".

### Ranked admin → root candidates

| # | Object.parameter (attr: writable) | Back end → sink | Room | Validation | Reachable as admin via raw object? | Confidence |
|---|---|---|---|---|---|---|
| 1 | `IP.Interface.i.IPv6Address.i.IPAddress` (Origin must be `Static`) | `beIpv6AddrSet` → `beIpv6AddrSetup` @0x18f1d8: `ip -6 addr add %s dev %s` → `system()`. On a `br*` (LAN) interface it runs for any value not starting with `fe80` | 48 chars | `beIpv6AddrConfigValidation` = stub | Yes: add an instance under the LAN IP interface (zhttpd calls `zcfgFeObjJsonAdd/Set` directly) | **likely** |
| 2 | `Routing.Router.i.IPv4Forwarding.i.DestSubnetMask` and `.GatewayIPAddress` | `zcfgBeRouteIPv4FwdConfig` → `zcfgBeStaticRouteConfig` → `zcfgBeStaticRouteAdd` @0x1e13d0 / `zcfgBeStaticRouteDel`: `route add/del -net %s netmask %s gw %s …` → `system()`. DestIPAddress is normalised by `inet_aton`, mask and gateway are not. Also replayed at boot (`beConfigBoot` @0x17ed88). A gateway on a default-route entry also reaches `beDefaultRouterSet` (`FUN_0017f710`, `route add default gw %s`) | 15 + 15 chars | `beRouterConfigValidation` = stub. DAL `static_route` is denied to admin, the raw object is not | Yes (add an IPv4Forwarding instance) | **likely** |
| 3 | `PPP.Interface.i.X_ZYXEL_LocalIPAddress` (also `X_ZYXEL_PppdPidFileName`, attr 0x190) | `zcfgBeWanPPPoeLaunch` @0x1e8c38: pppd command line via `strncat`, then `system()`. Username/Password are escaped (`zyUtilBackslashInsert`, safe); LocalIPAddress and linkname are not. `X_ZYXEL_IfName` is used as a `snprintf` **format** | 64 chars | none | Only if a PPPoE link can be brought up (needs a WAN Ethernet L2 link; `beWanL2LinkInfoGet` must succeed) | **guess** |
| 4 | `DSLite.InterfaceSetting.i.EndpointAddress` | `FUN_00150018` (DS-Lite start): `ip -6 tunnel add … remote %s …` → `system()` | 40 chars | `bedsliteIntfSetConfigValidation`: not empty only | Yes, but enabling DS-Lite changes the WAN default route (outage) | likely (code), disruptive |
| 5 | `SoftwareModules.ExecutionUnit.i.Extensions.CmdLineStart/CmdLineStop` | `beZyeeEUConfigLoad` @0x1a27f8: `zyeecmd notify %s -m "sys %s %s &"` → **`zos_formsys(1)`** (shell; value inside double quotes, so `$( )`/backticks/`"` work) | 512 chars | none | Needs an ExecutionUnit instance; this unit has 0 (`zyee_tmpSoftwaremoudle_before.json`) | guess (confirms/upgrades F-714) |

### Checked and ruled out (or downgraded)

| Sink | Why not |
|---|---|
| Ping `beIpPingDiagSet`, traceroute `beTraceRtDiagSet`, nslookup `beDnsDiagSet` | All use `zos_formsys(0)` → no shell. **Downgrades the "raw object: likely" verdicts in page 07 §5** to: argument injection + format string (`%`) + limited redirect hijack. Matches F-910. |
| `beIpv4AddrSetup` (`ifconfig %s %s netmask %s`) | `zcfg_system` → no shell |
| `bePeriodicConfigSetAction` (periodic_FOTA cron line) | only integers formatted |
| `beTr69ScheduleRebootAdd`, `beExecuteScriptFile`, `FUN_0019acfc` (wlguest), `runlifemote` | constant or internal strings only |
| Hostname echo (`FUN_00183ce4`) | `Filter_security_char` applied |
| PPP Username/Password | escaped with `zyUtilBackslashInsert` (every non-alphanumeric gets `\`) |
| `beIpIfaceNeighDisable`, QoS `ebtables/iptables/tc` builders, GRE, CLAT, interface `ifconfig`/`ip link` | interface names / numbers generated by the back end; QoS rule fragments not traced to the end (open) |
| Unauthenticated | No libzcfg_be sink is reachable without a session; the only pre-auth `system()` found stays F-708 (fixed `tar` command) |

## 3. The zhttpd crashes (Q-019)

Fingerprint in every core: a pointer whose **upper 32 bits are one lower** than a valid neighbour (heap
`0x55a686f9a0` next to bad `0x54a686f9c0`; libc data `0x7f8e4cba00` next to bad `0x7e8e4cba00`). json-c 0.15
(`libjson-c2 0.15-3.1`, asserts compiled out) keeps `uint32 _ref_count` at offset 4 of every object, so
`json_object_put()` on memory that is not a live json object subtracts 1 from the high half of whatever 8-byte
pointer sits at offset 0.

| Core(s) | Trigger | PC / LR → function | Root cause | Class | Beyond DoS? |
|---|---|---|---|---|---|
| 24680, 26413, 26737 | unauth `GET /DevInfo_Get` | PC `libclinkc+0x1a4ac` `cg_list_next` ← `cg_http_headerlist_get` (+0x2533c) ← `cg_http_headerlist_getvalue` ← `cg_http_packet_getheadervalue` ← libclinkc server loop | The URL table registers `FUN_0012a8f0` as a handler, so it receives the `CgHttpRequest*` but treats it as a `json_object**` out-parameter: `*param_1 = json_object_new_array()` overwrites `request->headerList` (offset 0), then `json_object_put(param_1)` decrements the high half of that field. libclinkc later walks the header list → unmapped address. | **type confusion** (request struct used as json out-pointer / as json_object) | **No: DoS only** — fixed decrement of a fixed field, no attacker data involved (likely) |
| 26686 | unauth `GET /deviceInfo.page` | PC `libjson-c+0x7304` `json_object_array_get_idx`+4, LR `zhttpd+0x296f4` in `FUN_001294ac` | `FUN_001294ac` calls `FUN_0012a8f0(&local)`; the same `json_object_put(param_1)` now hits the caller's stack slot, the array pointer loses 4 GiB, and `json_object_array_get_idx(local,0)` faults. | **type confusion** (`json_object_put(&ptr)` instead of on the object) | **No: DoS only** (likely) |
| 27090, 32743 | authenticated catch-all `PUT` (F-909, F-911) | 32743: PC in musl mallocng (libc+0x19f98, inside `free`) ← json-c value delete ← `lh_table_free` ← `json_object_put` ← `zhttpd+0x25a24`. 27090: PC `malloc+0x264` ← `array_list_new2` ← `json_object_new_array` ← `zhttpd+0x25a5c`. Both in `FUN_0012458c` (`zHttpRESTfulHandle`) right after the write | In the POST, PUT-single and PUT-multi branches each request value is linked into the stored object with `json_object_object_add(target, key, value)` **without `json_object_get()`**; then both `target` and the parsed request are released → every value is released twice. The crash happens in the allocator during that teardown or the next allocation, with a mallocng-context pointer minus 4 GiB in registers (same fingerprint) → heap metadata corrupted. Defect: confirmed (code). Link to the crash: likely. Exact reuse sequence: not reconstructed. | **double release / use-after-free** of json-c objects on the musl mallocng heap | **guess**: attacker (any logged-in level) controls JSON types, sizes and count; mallocng's out-of-band metadata makes classic exploitation hard; not attempted |

Correction: page 10 and F-902 attach the json-c crash to `/DevInfo_Get` and the libclinkc crash to
`/deviceInfo.page`. By the handler table (page 07: `/DevInfo_Get` = `FUN_0012a8f0`, `/deviceInfo.page` =
`FUN_001294ac`) and the LR in `FUN_001294ac`, it is the other way round. One bug (`FUN_0012a8f0`) causes both.

## 4. Tooling notes

- `zcfg_schema.bin` (in `/etc/zcfg_schema.tar.gz`): the OID **is** the byte offset of the object record. Record:
  u16 name offset into `zcfg_objName.bin`, u16 parameter count, attributes at +0xc, parameters from +0x38, 0x18 bytes
  each: u16 name offset into `zcfg_paramName.bin`, u8 type (9 string, 6 uint, 3 int, 1 bool, 13 u64 …), u32 size at +4,
  u32 attributes at +8 (0x80/0x10 = writable, 0x08 = read-only). Struct offsets = sizes laid out in order, 4-byte
  alignment for int types. [confirmed by the nslookup cross-check]
- No aarch64 disassembler was available (no capstone, WSL objdump is x86 only); crash mapping used ELF symbols of
  json-c/libc plus the Ghidra function list.

## 5. Open
- Confirm candidates 1 and 2 on the unit (plan in the reply / log), then upgrade to confirmed.
- Whether `zcmd` and `zhttpd` run as root (expected; check with `ps` over SSH).
- QoS classification string parameters into `ebtables/iptables` (`zcfgBeQos*`) not traced to the end.
- Format-string impact of `%` in diagnostic host names (zcmd crash or more).
