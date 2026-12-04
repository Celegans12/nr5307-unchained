# 13 — UPnP IGD: zupnp and libclinkc

Firmware V1.00(ACJG.1)NR53_b17D0430. **Static analysis only** (decompiled code, rootfs, the owner's own config dump and
the round-3 iptables/netstat captures); nothing here was sent to the device. Findings F-1301 … F-1312 (IDs proposed by
this page; not yet copied into `findings.md`).

Evidence files:
- `decompiled/zupnp_full.c` — new full Ghidra 12.2 export of `/bin/zupnp` with functions created at every code pointer
  in `.data` (the SOAP action handlers are only reachable through tables, so the old `decompiled/all/zupnp.c` lacks
  AddPortMapping/DeletePortMapping). `decompiled/zupnp_tables.txt` — dump of `.data` 0x42c300–0x42ca00
  (`{name, handler}` tables).
- `decompiled/all/libclinkc.so.c` (CyberGarage CyberLink for C 2.x, Zyxel-modified; Ghidra base 0x100000).
- `firmware_fs/rootfs/bin/zupnp.sh`, `decompiled/all/esmd.c` (start), `artifacts/r2_data/p43_user_data/xdata/zcfg_config.json`
  (UPnP state), `artifacts/r3_verify/iptables.txt`, `listening.txt`.
- Source file names from log strings: `zupnp.c`, `zupnp_igd.c`, `zaction.c`, `zquery.c`, `zupnp_wanipconn.c`,
  `zupnp_wanpppconn.c`.

## Findings (proposed)

- **F-1301** — `AddPortMapping`/`DeletePortMapping`: `NewInternalClient` and `NewRemoteHost` (≤15 chars each) go
  unquoted into `iptables` command lines run with `system()` → unauthenticated OS command injection from the LAN,
  likely as root (§4). confirmed (static), not executed
- **F-1302** — No requester check: any LAN client can map a WAN port to any other LAN host (§3). confirmed (static)
- **F-1303** — No authentication or ownership: anyone on the LAN can list, overwrite and delete all mappings. confirmed
- **F-1304** — Lease 0 accepted (permanent until zupnp restart), no expiry clean-up found, no mapping limit; external
  ports 1024–65535 only, single ports. confirmed / likely (expiry)
- **F-1305** — Generic `Set*` SOAP actions write TR-98 objects without login (`SetConnectionType`,
  `SetEnabledForInternet`, …); effect not traced. likely / guess
- **F-1306** — GENA `SUBSCRIBE` accepts any `CALLBACK` URL (CallStranger class), unlimited subscribers. confirmed (code)
- **F-1307** — Mapping to the router itself or to an Internet host is blocked by the existing firewall
  (`INPUT ! -i br+ -j DROP`, `FORWARD_BLOCK_NONLAN`), not by zupnp. likely
- **F-1308** — libclinkc body reading: huge `Content-Length` → huge `malloc`+`memset`; unbounded unchunked/chunked
  bodies → memory exhaustion DoS. No stack overflow found in zupnp's paths. likely
- **F-1309** — Missing in-arguments → NULL dereference in Add/DeletePortMapping → zupnp restarts and drops all
  mappings. likely
- **F-1310** — Round-3 zhttpd crash: PC = `cg_list_next`+0x38, LR = `cg_http_headerlist_get`+0x40 → header lookup on
  an invalid/freed HTTP packet in zhttpd. likely; no sign it is reachable via zupnp (guess)
- **F-1311** — Browser: cross-origin requests are stopped by CORS preflight (custom `SOAPACTION` header / methods);
  no `Host` check, so DNS rebinding is a possible route. guess
- **F-1312** — Device description (no login) exposes model, serial number, UDN and the GUI URL. confirmed

## 1. How it starts and what is exposed

| Item | Detail | Conf. |
|---|---|---|
| Launch | `esmd` `processRequest` (and `beUpnpConfigLoad` in libzcfg_be) run `zupnp.sh &` or, when `X_ZYXEL_NATTEnable` is true, `zupnp.sh -N &`. `zupnp.sh` restarts `/bin/zupnp` 2 s after any exit. | confirmed |
| Owner's state | `UPnP.Device.Enable=true`, `X_ZYXEL_NATTEnable=true`, `X_ZYXEL_Status=Enabled` → **`-N` mode** (port mapping allowed). | confirmed (config) |
| `-N` gate | Action listener `FUN_00405ca0`: without `-N` every action whose name contains `PortMapping` is refused; with `-N` they are dispatched. No other gate. | confirmed |
| Sockets | TCP 192.168.1.1:38400 (HTTP: description, SOAP control, GENA eventing), UDP 0.0.0.0:1900 (SSDP). WAN: `INPUT_GENERAL ! -i br+ --dport 1900 -j DROP`; 38400 only bound to the LAN IP and caught by the final `! -i br+ -j DROP`. | confirmed (live captures F-904/F-905) |
| Privileges | Started by root `esmd` via `system()`; no `setuid`/`setgid` in zupnp. | likely root |
| Authentication | None. libclinkc's HTTP digest/basic code exists (used by zhttpd) but the UPnP device path never calls it. No check of the requester's address anywhere in zupnp (no `getpeername`/`inet_*`/remote-address use). | confirmed |

## 2. What zupnp implements

Device description (`zupnpIgdDescGenerate` `FUN_004047b0`, written to `/tmp/igd.xml`, parsed with
`cg_upnp_device_parsedescription`): `InternetGatewayDevice:1` with `URLBase http://<LAN IP>:38400/`,
`presentationURL http://<LAN IP>:<RemoteManagement Service.1 port>/` (the web GUI), friendly/model name, **serial
number** and UDN; services Layer3Forwarding → WANDevice.n (WANCommonInterfaceConfig) → WANConnectionDevice.n
(WAN*LinkConfig, WANIPConnection.n / WANPPPConnection.n built from the TR-98 tree, only for the default-route WAN —
`zupnpDefRouteVerify` `FUN_00404190` runs `route | grep default`). LANHostConfigManagement has handlers but is **not**
put into the description, so its control URL is not registered (its `Set*` actions — DHCP range, subnet mask, DNS,
domain — are unreachable). confirmed

Action dispatch (`FUN_00405ca0` → per-service tables, `zupnp_tables.txt`):

| Service | Actions → handler |
|---|---|
| WANIPConnection:1 (`0x42c508`) | `AddPortMapping` `FUN_00407dfc`, `DeletePortMapping` `FUN_00408648`, `GetGenericPortMappingEntry` `FUN_00407780`, `GetSpecificPortMappingEntry` `FUN_00407a74`; `SetConnectionType`, `SetAutoDisconnectTime`, `SetIdleDisconnectTime`, `SetWarnDisconnectDelay` → generic setter `FUN_00405dfc` (`zupnpGeneralSetAction`: writes the first in-argument into the TR-98 object with `zcfgFeTr98ObjSet`); `Get*` → `FUN_0040622c`; `RequestConnection`/`RequestTermination`/`ForceTermination` → `FUN_004063f4` (logs "not implemented"). |
| WANPPPConnection:1 (`0x42c638`) | same set (`FUN_004091b8` add, `FUN_00409a70` delete) plus `GetUserName`, **`GetPassword`** (generic getter; reads the TR-98 PPP object). No PPP WAN on this cellular unit, so not offered here. |
| WANCommonInterfaceConfig:1 (`0x42c7d8`) | **`SetEnabledForInternet`** → generic setter; `GetCommonLinkProperties`, `GetTotalBytes*`, `GetActiveConnection` … |
| Layer3Forwarding:1 | any `Get*`/`Set*` → generic getter/setter (`FUN_0040afcc`), i.e. `SetDefaultConnectionService` writes TR-98. |
| WANPOTSLinkConfig | `SetISPInfo` `FUN_0040abf8`, `SetCallRetryInfo` `FUN_0040ae14` (TR-98 writes; service only exists with a POTS WAN). |
| Link-config services | `Get*` only. |

Eventing: libclinkc GENA (`cg_upnp_device_httprequestrecieved` 0x13bab0 → `FUN_0013cb60` → new subscription
`FUN_0013ce0c`). SSDP: `cg_socket_recv` 0x120e34 (512-byte buffer, bounded). confirmed

## 3. Port-mapping policy (`zupnpWanIpConnAddPortMapping` `FUN_00407dfc`)

| Question | Answer | Conf. |
|---|---|---|
| Internal host must be the requester? | **No.** `NewInternalClient` is copied (`strncpy` 15 bytes) with no comparison to the source address and no IP-format check. Any LAN client can forward a WAN port to **any other LAN host**. | confirmed |
| Format validation of `NewRemoteHost` / `NewInternalClient` | None (no `inet_aton`, no character filter). | confirmed |
| External port | Single port only (no ranges), must be 1024–65535 (`syslog "External port should be 1024 ~ 65535"`). Internal port: no check. | confirmed |
| Lease 0 | Accepted → rule without time match, **permanent until zupnp restarts** (mappings live only in memory, list `DAT_0042cac0`; flushed by `zupnpFlushIptables` `FUN_0040a668` at start). | confirmed |
| Lease > 0 | `FUN_0040a570` adds `-m time --datestart … --datestop …` (local time); no expiry timer was found that deletes the entry, so the rule just stops matching. | likely |
| Limit on number of mappings | None found (each = 400-byte entry + 2 iptables rules + 2 `system()` calls). | confirmed |
| Who can delete / list | `DeletePortMapping` has no owner check; any LAN client can delete or overwrite (same port/protocol) another host's mapping. `GetGenericPortMappingEntry` lists all. | confirmed |
| Map to the router itself (`InternalClient` = 192.168.1.1) | DNAT goes to INPUT, where WAN traffic hits `INPUT ! -i br+ -j DROP` → not reachable from WAN. 127.0.0.1 is a martian for non-lo input. | likely (from iptables, not tested) |
| Map to an Internet host (UPnProxy relay) | `FORWARD_BLOCK_NONLAN -o ccmni1 -j DROP` for sources outside 192.168.1.0/24 blocks WAN→WAN relaying. | likely |
| Interface | DNAT rules carry `-i <WAN ifname>` (IP.Interface `X_ZYXEL_IfName`, e.g. `ccmni1`) when set, so LAN traffic is not hijacked. If the name were empty the rule would match on all interfaces. | likely / guess |

## 4. How mappings are applied — command injection

`FUN_0040a514` → `FUN_00409d90` builds iptables command lines with `sprintf`/`snprintf(…, 0x100, …)` and runs each
through `FUN_00403800` = **`system()`** (so `/bin/sh -c`):

- `iptables -t nat -A NAT_PORT_MAPPING_UPNP_{1..4} -i <if> -p tcp|udp [--source <NewRemoteHost>] [--dport <ext>] [-m time …] -j DNAT --to <NewInternalClient>[:<int>]`
- `iptables -A FORWARD_PM_UPNP -i <if> -p tcp|udp -d <NewInternalClient> [--dport <int>] … -j ACCEPT`
- the same with `-D` on DeletePortMapping and when an existing entry's lease/enable changes.

| Field | Reaches shell? | Limit |
|---|---|---|
| `NewInternalClient` | **yes, unquoted** (twice per mapping) | 15 bytes |
| `NewRemoteHost` | **yes, unquoted** (`--source %s`) when non-empty | 15 bytes |
| `NewProtocol` | no — only compared; output is the constant `tcp` or `udp` | 3 bytes |
| `NewPortMappingDescription` | no — stored, returned in SOAP and in the zcfg message (type 0xca) to the GUI, rendered by Vue `{{ }}` (escaped) | 255 bytes |
| Ports, lease | integers (`%u`, `atoi`) | — |
| Time strings | `strftime` output | — |

Preconditions for the command to run: `-N` mode (true here), WANIPConnection in the description, external port
1024–65535, `NewEnabled` = `1`, non-empty `NewInternalClient`. **Unauthenticated OS command injection from the LAN as
(likely) root, payload ≤ 15 characters per field** — the code path is confirmed statically; not executed on the device.
Contrast F-910: the DNS diagnostic uses `zos_formsys` without a shell; zupnp uses plain `system()`.

## 5. Other control-plane issues

- **Unauthenticated TR-98 writes**: the generic setter `FUN_00405dfc` passes one SOAP argument to
  `zcfgFeTr98ObjSet` for `SetConnectionType`, `Set*DisconnectTime/Delay`, `SetEnabledForInternet`,
  `SetDefaultConnectionService` (and `SetISPInfo`/`SetCallRetryInfo` where present). Whether the TR-98 mapping layer
  applies them (e.g. `EnabledForInternet=0` taking the WAN down) was not followed into libzcfg_fe_tr98. likely (write
  attempted) / guess (effect)
- **Eventing / CallStranger**: `FUN_0013ce0c` takes the `CALLBACK` URL verbatim (only `<`/`>` trimmed) — any host, any
  port, any path, not limited to the subscriber or the LAN; timeout capped at 300 s; unlimited subscribers, each
  subscription starts a notify thread (`cg_upnp_service_createnotifyallthread`). The router will send `NOTIFY` HTTP
  requests to arbitrary Internet addresses on request of a LAN client (CVE-2020-12695 class). confirmed (code)
- **Info**: the description (`/description.xml`, the CyberLink default path, and `/tmp/igd.xml`) contains model,
  serial number and UDN without login (same class as F-901). confirmed
- Argument values persist in libclinkc's shared action objects between requests; only out-arguments are reset
  (`FUN_00406440`). An omitted in-argument reuses the previous caller's value. likely

## 6. libclinkc memory safety (HTTP/SSDP/SOAP as used by zupnp)

| Area | Observation | Conf. |
|---|---|---|
| `cg_socket_readline` 0x1209fc | bounded by caller's buffer; discards the rest of long lines | confirmed safe |
| `cg_http_packet_read_headers` 0x122814 | no limit on number of headers (memory only) | confirmed |
| `cg_http_packet_read_body` 0x122cd4 | `Content-Length` read as long, truncated to `int`, `malloc(len+1)` + `memset` of the whole size → a large value commits up to ~2 GB → OOM kill (possibly of other daemons). Without length/chunked: reads until close, unbounded growth. | likely DoS |
| `cg_http_packet_read_chunk` 0x122964 | chunk size limited to 1–29999, total unbounded | confirmed (DoS only) |
| SOAP: `cg_soap_request_retrieve_soapaction_name`, `cg_soap_request_getbodynode`, `cg_xml_node_getchildnodewithnamespace` | heap buffers sized with `strlen` — no overflow | confirmed |
| SSDP `cg_socket_recv` 0x120e34 | `recvfrom(…, 0x200)` into 520-byte buffer, NUL at `[len]`; `getnameinfo` into 32-byte numeric buffers (overflow returns an error, not a write) | confirmed safe |
| Missing in-arguments | `DeletePortMapping` calls `strncpy(buf, NULL, 3)` when `NewProtocol` was never set; `AddPortMapping` does `strcmp(NULL, "1")` without `NewEnabled` → NULL dereference → zupnp crash, restart after 2 s, **all mappings flushed**. Only if the argument has never been set since start (see §5). | likely (DoS) |
| Serialisation | `cg_upnp_device_httprequestrecieved` takes one global mutex for every request → one slow handler blocks all UPnP | confirmed |

No fixed-size stack-buffer overflow was found in the paths zupnp uses.

**Crash sites from round 3 (F-902, zhttpd core):** PC `libclinkc+0x1a4ac` = `cg_list_next`+0x38 (0x11a474), the load of
`list->next`; LR `libclinkc+0x2533c` = `cg_http_headerlist_get`+0x40 (0x1252fc), the first `cg_list_next(headerlist)`.
So zhttpd looked up an HTTP header on a header list pointer that was non-NULL but invalid — a freed or never-initialised
`CgHttpPacket` (use-after-free or uninitialised request), not a parser overflow. likely. Which zhttpd caller does it is
not visible without a full stack walk of the core. zupnp calls `cg_http_headerlist_get` only on the live request
(`SOAPACTION`, `CALLBACK`, `SID`, `NT`), so there is no sign the zhttpd bug is reachable through zupnp. guess

## 7. Impact

**LAN attacker** (any LAN or main Wi-Fi client; guest Wi-Fi is not on br0's main subnet — not checked for 38400):
1. Root command execution on the router via `AddPortMapping` (§4) → full compromise, persistence via `/data`.
2. Without injection: permanently expose any LAN host's port (≥1024 external) to the Internet, delete or replace other
   hosts' mappings, unlimited mappings (iptables/memory DoS), unauthenticated TR-98 writes (§5), use the router as a
   NOTIFY sender to arbitrary Internet hosts, crash/restart zupnp.

**WAN attacker**: nothing directly (1900 dropped, 38400 LAN-bound; F-904). Mappings created from the LAN are
reachable from the Internet if the WAN address is publicly routable.

**Malicious web page**: a cross-origin `fetch` to `http://192.168.1.1:38400/` needs a `SOAPACTION` header or the
`M-POST`/`SUBSCRIBE` method — both trigger a CORS preflight, and libclinkc answers `OPTIONS` with 400, so the request
is not sent. guess→likely. **DNS rebinding** is the remaining route: libclinkc does not check the `Host` header (none
seen in `cg_upnp_device_httprequestrecieved`), so a page whose host name is rebound to 192.168.1.1 on port 38400 could
send the SOAP request same-origin, which would make §4 browser-reachable. Chrome's Local Network Access permission
prompt (rolled out 2025) and similar protections in other browsers reduce this. guess (not tested)

## 8. Recommended fixes (for the disclosure)

1. Never build shell commands from SOAP input: validate `NewInternalClient`/`NewRemoteHost` with `inet_pton`, and
   run iptables with `execve`-style argument arrays (or libiptc).
2. Allow `NewInternalClient` only equal to the requesting client's address (UPnP IGD v2 / miniupnpd `secure_mode`);
   restrict to the LAN subnet and never the router's own addresses.
3. Enforce leases (remove expired entries), cap the number of mappings per client and in total, require ownership for
   delete.
4. Remove the generic `Set*` actions (or restrict them to read-only); remove `GetPassword`.
5. GENA: accept only callback URLs whose host equals the subscriber's address on the LAN; cap subscribers.
6. libclinkc: cap Content-Length/total body/header count, reject missing required arguments, validate `Host`
   (anti-rebinding). Consider replacing CyberLink with maintained miniupnpd.
7. Ship UPnP with NAT-T (`-N`) **off** by default; until fixed, owners should turn UPnP off in the GUI.

## 9. Safe checks on the device (read-only, or one reversible test mapping)

1. `ps w | grep -i zupnp` — confirm `-N` and the user (root?).
2. `cat /tmp/igd.xml` — which services are offered (WANIPConnection present?).
3. `iptables -t nat -S | grep UPNP; iptables -S FORWARD_PM_UPNP` — current mappings (expect empty).
4. From the laptop, `upnpc -l` (miniupnpc) — lists the IGD, external IP and mappings (read-only SOAP `Get*`).
5. One test mapping to **another** LAN host with nothing listening: `upnpc -a <other LAN IP> <int port> <ext port ≥1024> TCP 0`,
   then step 3 again (check `-i ccmni1`, `--to <other host>`), then `upnpc -d <ext port> TCP` and step 3 to confirm the
   rules are gone. Record in BASELINE with the delete command first. Confirms F-1302/F-1303.
6. Optional, with a lease: same with lease 60, wait 2 min, step 3 — does the rule remain after expiry? Delete it.
7. Not recommended without explicit agreement: the injection marker test (like F-910). If done, use a harmless
   marker under `/tmp`, record it in BASELINE, and delete the mapping afterwards; a malformed rule is removed by
   restarting zupnp (`killall zupnp`; zupnp.sh restarts it and flushes all UPnP chains).
