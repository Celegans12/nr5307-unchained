# 24 — wapp (MediaTek Wi-Fi application daemon): features, sockets, parsers, sinks

Firmware V1.00(ACJG.1)NR53_b17D0430. **Static analysis only**, 4 Dec 2026 (no contact with the device or any host).
Coordinated disclosure pending: items are described at function/address level only; no frames or PoC were built.
Answers Q-026 and Q-024.

Sources: `decompiled/all/{wapp,wappctrl,libmapd_interface_client.so}.c`, `decompiled/all/mt_wifi.ko.c` (driver side of
each event), new Ghidra decompiles of functions missing from the bulk export (`main` @ `0x409910`,
`genl_event_handler` @ `0x418fdc`, `wapp_event_handle` switch @ `0x42c4c0`, project `~/ghidra_projects/r11_wapp`),
`firmware_fs/rootfs/{usr/bin/wapp,usr/bin/wapp_openwrt.sh,etc/init.d/wapp,lib/wifi/wifi_services.lua,etc/wapp_ap*.conf}`,
runtime copies in `firmware_fs/runtime/etc/` (`config/wapp`, `wapp_main_inf.conf`, `wapp_ap.conf`, `dpp_cfg.txt`,
`map/*`, `wireless/mediatek/mt7990.b0.dat`/`.b1.dat`), `usr/lib/opkg/info/wapp.control`.
wapp is stripped; names come from its own debug strings (`"[wappd][%s][%d]","<name>"`).

Confidence: **confirmed** = seen in code/config; **likely** = strong code evidence, not run; **guess** = plausible,
not checked. No secrets are reproduced.

## 1. Build and start-up

- Package `wapp` 1.0, source `feeds/mtk/system/wlan_daemon/wappd` (same tree as the wappd of CVE-2024-20017),
  `SourceDateEpoch` 1699422672 = **8 Nov 2023**; binary reports `WAPP version v5.0.0.0`, cmm type `MAP_R3_v0.0.3`. — confirmed
- Start: `S80wapp` → `init.d/wapp` (uci `wapp.wapp.enable=1` in factory and runtime) → procd runs
  `wapp_openwrt.sh`, which also runs after every `wifi up/reload` via `wifi_services.lua`. The script relies on
  `/sbin/l1dat`, which **does not exist** in this firmware, so `Bss_Num` is empty and no `-c<if>` arguments are
  built; the runtime `wapp_main_inf.conf` (`all_main_inf=`) and `wapp_ap.conf` (`conf_list=`) are empty.
  Net command line: **`wapp -d1 -v2 -iNL80211`**. `-c` is ignored by `process_options` @ `0x41ebd8` anyway;
  wapp finds interfaces itself (`wapp_get_wireless_interfaces` @ `0x42edd8`). — confirmed (script/config/code);
  whether it is running at a given moment is not verified (`zyqtl_EasyMesh_stop` and `wifi_service_misc_clean`
  do `killall wapp`).
- wapp is put in the background by the script, so procd does not supervise it: a crash is not respawned until the
  next Wi-Fi reload/reboot. — likely

## 2. Features: compiled in vs. active on this unit (Q-026 task 1)

`-iNL80211` sets `wapp+0xfc = 1` in `wapp_cmm_init` @ `0x42e524`; that flag drives most of the table.

| Feature | Compiled in | Active here | Evidence | Confidence |
|---|---|---|---|---|
| **IAPP** (802.11F, UDP 3517) | **no** — no IAPP strings, no handler, no UDP bind in the 1.28 MB binary; no other rootfs binary has IAPP code (only `tcpdump`'s dissector) | — | string/import scan | confirmed |
| 802.11k RRM (beacon request/report) | yes (`driver_rrm_onoff` @ `0x412220`, `driver_rrm_send_bcn_req_param` @ `0x412308`, `wdev_bcn_report_handle` @ `0x441fd8`) | wapp does **not** switch RRM on: `wapp_set_ap_config` @ `0x4302ac` calls WNM/RRM-on only when `wapp+0xfc == 0` (WEXT). Driver RRM is on by `.dat` (`RRMEnable=1`). Beacon reports are only consumed for requests wapp made (MAP steering) | code | confirmed |
| 802.11v WNM/BTM | yes (`wapp_event_btm_query` @ `0x48a8b8`, `wapp_event_btm_rsp` @ `0x48a7bc`, `nr_peer_btm_query_action` @ `0x42bbc0`) | **not wired**: these sit in event-ops slots +0x08/+0x18 (table `0x546b48`), called only from the WEXT `RTM_NEWLINK` path (`netlink_init` @ `0x412bf8`, opened only by `driver_wext_init` @ `0x40dc8c`). The NL80211 dispatcher calls only slots +0x00, +0x30, +0xb8 | code + xrefs | confirmed |
| MBO / OCE | yes (`mbo_init` @ `0x40b448`, `oce_init` @ `0x40d2d4`) | **off**: skipped by `wapp_cmm_init` when `wapp+0xfc != 0` | code | confirmed |
| Hotspot 2.0 / ANQP / GAS | yes (`anqp_init` @ `0x457ca0`, `hotspot_*`, ANQP request @ `0x48ae90`) | **off**: `anqp_init` skipped; `main` runs the plain eloop instead of `hotspot_run` when `wapp+0xfc != 0`; `conf_list` empty, so no per-BSS hotspot config. `/etc/wapp_ap_ra0.conf` is MediaTek's Wi-Fi Alliance test-bed sample (interworking=1) and is not loaded | code/config | confirmed |
| DPP | yes (full configurator/enrollee/relay) | context always allocated (`0x4ae2f4`), `wapp_dpp_config_init` @ `0x42020c` reads `/etc/dpp_cfg.txt`; TCP controller started only if configurator support and a flag are set (not in F-905's port list → not running). The driver forwards DPP public action frames only when its `DppEnable` flag is set (`PeerPublicAction` checks `ad+0x1380c50`); `DppEnable` is absent from the runtime `.dat` → likely off | code/config | confirmed (code) / likely (off) |
| WPS | yes (PBC trigger, WSC profile handling, F-1407) | event handlers active; the shell paths need a backhaul-STA (agent) context, see §5 | code | confirmed |
| EasyMesh / MAP glue | yes (`map_init` @ `0x461a6c` always) | `MapMode` read from the BN0 profile (`mt7990.b0.dat`, `MapMode=0`) → `wapp_create_arp_socket` @ `0x43a714` and MAP start-up skipped; mapd/p1905 not running (page 14) | code/config | confirmed |
| QoS mgmt (MSCS/SCS/DSCP policy) | yes | `wapp_drv_qos_init` @ `0x492394` always; QoS action events handled (§4) | code | confirmed |
| CoSR (coordinated spatial reuse, Wi-Fi 7) | yes | handlers gated by a per-BSS CoSR flag (`wdev+0x255`), likely 0 | code | likely off |
| Client steering | via mapd | off (mapd not running) | page 14/21 | confirmed |

## 3. Sockets and interfaces

| Socket | Where | Active by default | Confidence |
|---|---|---|---|
| Generic netlink `nl80211`, "vendor" multicast group (driver events) | `driver_nl80211_init` @ `0x4169f8` → `genl_event_handler` @ `0x418fdc` (MTK vendor id 0xce7, subcmds 1,2,3,5,9) | yes | confirmed |
| Netlink protocol 27 (QoS module) | `wapp_drv_qos_init` @ `0x492394` | yes (kernel-side peer only) | confirmed |
| `NETLINK_ROUTE`, group RTMGRP_LINK (WEXT custom events) | `netlink_init` @ `0x412bf8` | **no** (WEXT driver only) | confirmed |
| Unix datagram `/tmp/wapp_ctrl` (commands from mapd / `wappctrl`) | `wapp_ctrl_iface_init` @ `0x42af80` | yes; no `chmod`, so mode follows umask (root-only connect with the usual 022) | confirmed / likely |
| Unix `/tmp/wapp_server` | `wapp_iface_open_sock` @ `0x48e150` | yes (local) | confirmed |
| wpa_ctrl client to hostapd/wpa_supplicant (`/var/run/hostapd`) | `wapp_ap_wpactrl_init` @ `0x44d764`, `wapp_sta_wpactrl_init` @ `0x4503fc` | yes (client side) | confirmed |
| `AF_PACKET` ARP sockets | hotspot proxy-ARP @ `0x450f48`; `wapp_create_arp_socket` @ `0x43a714`; helpers @ `0x48f698`/`0x48f8ac` | no (hotspot/MAP only) | likely |
| **TCP 7871** (`0x1ebf`, DPP controller, `INADDR_ANY`) | `dpp_controller_start` @ `0x4a0dcc`; accept in `dpp_controller_tcp_cb` @ `0x49c8c8` | no (conditional; absent from F-905) | confirmed |
| Outbound TCP (DPP relay) | `dpp_relay_rx_action_map` @ `0x49f59c`, `dpp_parse_1905_frame` @ `0x4a0c18` | no (MAP+DPP) | confirmed |
| `AF_INET` UDP | `driver_wext_init`, `wapp_get_mac_addr_by_ifname` etc. | ioctl handles only, never bound | confirmed |

**No TCP or UDP listener belongs to wapp in the default state**, which matches F-905 (no wapp port in the live netstat).
WAN/cellular and LAN hosts cannot reach wapp directly; its only remote input is over-the-air frame content that the
driver passes up as nl80211 vendor events.

## 4. Network-facing parsers (Q-026 task 2)

### 4.1 CVE-2024-20017 class (IAPP) — not present

From my own knowledge of the CVE (not re-checked online): CVE-2024-20017 (CVSS 9.8, MediaTek bulletin March 2024) is
an out-of-bounds write in wappd's IAPP receive path. A length field taken from the IAPP/UDP 3517 packet header was used to
copy into a fixed-size stack buffer without a bound, so a LAN-side UDP packet could take over the daemon. This build's
source date (Nov 2023) is older than the fix, but **the IAPP module is not compiled into this wapp**: no IAPP code,
no UDP socket bound to any port, no 3517 constant used for a socket. The CVE path is absent. — confirmed (absence);
CVE details are own knowledge.

### 4.2 Driver events that carry over-the-air content

`genl_event_handler` @ `0x418fdc` hands handlers only a pointer to the vendor attribute (`attr+4`), not its length.
Every handler trusts length fields that the driver wrote inside the event, so safety depends on the driver capping
them (design weakness, confirmed). Event IDs are dispatched in `wapp_event_handle` (switch @ `0x42c4c0`).

| # | Handler (event) | Input / reasoning | Verdict | Confidence |
|---|---|---|---|---|
| W1 | `wapp_handle_qos_action_frame` @ `0x496b8c` (0x46) | Robust-AV / DSCP action frames from an **associated** client. Driver `QoS_PeerRobust_AV_Action` @ `0x28fee4` forwards MSCS requests whose sub-element is not 0x0d via `receive_qos_action_frame` @ `0x28e624` (frame ≤ 0x140 bytes); no feature gate seen. wapp accepts `frm_len` 1..0x143, copies it to a heap buffer of that size, then reads header bytes at +0x10..+0x1d without a minimum-length check | small heap **over-read** for short frames; no write | likely, low |
| W2 | `wapp_mscs_action_frame_process` @ `0x496114` | `memcpy(0x5496a5, desc, desc[1])`: the MSCS descriptor length byte (≤ 255) is not checked against the remaining frame, so up to ~250 bytes past the heap copy are read. The destination lies inside a 0x211-byte global (no write overflow). The result goes only to mapd (message 0xd8), which is not running | heap **over-read**, no information returned over the air | likely, low |
| W3 | `wdev_cli_probe_handle` @ `0x4408dc` (0x0a) | Copies a length byte (≤ 255) into a 200-byte slot of a 0xf0-stride table; the driver caps it at 200 (`wapp_send_cli_probe_event` @ `0x3ba04c`). Ignored unless MAP is configured | safe by driver contract | confirmed |
| W4 | `wdev_cli_join_handle` @ `0x448468` (0x08) | Association-request IEs, copy bounded at 0x400 | bounded | confirmed |
| W5 | `wdev_bcn_report_handle` @ `0x441fd8` (0x14) | Running total checked ≤ 0x400 into a 0x40a buffer, chunk ≤ 200; only for a STA with an outstanding request | bounded | confirmed |
| W6 | `wapp_event_get_neighbor_report_list` @ `0x42b704` (0x4e) | Driver's configured NR list (not over-the-air); 128 × 0x1f entries inside a 0xf81 area, explicit checks | bounded | confirmed |
| W7 | `ev_get_dpp_action_frame` @ `0x44586c` → `wdev_handle_dpp_action_frame` @ `0x4456f0` (0x30) | Pre-association DPP public action frames (no authentication at all) — the most exposed parser if enabled. Gated by driver `DppEnable` (likely off) | not audited in depth | guess (to audit if DPP is ever enabled) |
| W8 | `wdev_get_cosr_action_frame` @ `0x445080` (0x50) | Frames from other APs; length 1..0x13c checked; gated by CoSR flag | not audited further | likely off |
| W9 | BTM query/response, ANQP request (`0x42bbc0`, `0x48a7bc`, `0x48ae90`) | Only reached through the WEXT path | unreachable here | confirmed |

LAN-side input: none (no socket, §3). Local inputs (`/tmp/wapp_ctrl`, mapd messages such as
`map_config_wireless_setting_msg` @ `0x469670`) are root-only and covered on pages 14/21; the `strcpy`/`strcat` sites
in the sink index (all in `0x469670`, `0x482dd8`) carry explicit length checks.

## 5. Command-execution sinks (Q-026 task 3)

The sink index lists 70 `system()` lines, 1 `popen`, 1 `execvp` in wapp. Classified:

| Sink | Data | Assessment | Confidence |
|---|---|---|---|
| F-1407 `wdev_bh_sta_connect_wsc_profile` @ `0x446690` | WPS-received SSID/PSK → `mwctl %s set ApCliSsid=%s` / `ApCliWPAPSK=%s` | unchanged: unquoted, reached from `ev_handle_wsc_config_write` @ `0x446cdc` only when a backhaul STA (`map+0x198`) exists and the device is not in MAP turnkey mode | sink confirmed, reachability guess |
| **New:** `FUN_00484b08` @ `0x484b08` → `FUN_00482fac` @ `0x482fac` | Same WPS profile (SSID, PSK, auth/encryption) | Writes `BhProfileSsid0=…`/`BhProfileWpaPsk0=…` to **`/data/map_cfg_agent_bh_profile.txt`** (persistent). For an existing key it runs `system("sed -i 's/<key>.*/<key>=<value>/g' <file>")`: the value sits inside single quotes, so a `'` in the SSID or passphrase ends the quoting (shell injection as root). A newline in the value also injects extra lines into the file. Called from `ev_handle_wsc_config_write` **before** the checks that gate F-1407, when `wapp+0x11cd0 == 1` (set by `wapp_wps_pbc_trigger` @ `0x439968`, reached from the MAP control message `wps_pbc_trigger` in `map_handler` @ `0x47d980`, when the backhaul-WPS flag is set) or `wapp+0x11ccc == 1`. Realistic attacker: a rogue WPS registrar AP answering an extender's backhaul PBC. Not reachable while the unit is a controller with EasyMesh off | sink confirmed; reachability guess |
| `map_receive_addtional_bh_assoc_msg` @ `0x47389c`, `map_config_backhaul_connect_msg` @ `0x46decc`, `map_config_backhaul_steering_msg` @ `0x46d45c`, `wdev_set_ch` @ `0x449c78`, `wapp_send_btm_rsp` @ `0x4897b4`, `stop_con_ap_wps`/`stop_con_cli_wps` @ `0x483794`/`0x48392c`, `map_receive_disconnect_apcli_msg` @ `0x469064` | interface names, MACs (`%02x`), channel numbers, auth/encryption names from fixed tables | not injectable | likely safe |
| `map_config_wireless_setting_msg` @ `0x469670` | 1905 BSS config | escaped (page 14) | confirmed |
| `get/set_br_default_ip`, `enable/disable_dhcp_client/server` @ `0x48fa70`–`0x4906a0`, `read_system_command_output` @ `0x48407c` | uci output, local interface names, PIDs | local data only | likely safe |
| `dpp_fetch_dpp_akm_param` @ `0x4b6f20` | `mwctl %s set DppEnable=1;` with an interface name | not network-controlled | likely safe |
| `os_exec`-style `execvp` @ `0x40dad4`; `libmapd_interface_client` `os_exec` @ `0x107a4c` | argv arrays (`wifi_config_save`, `mwctl`, `/etc/uci2map.lua`) | no shell | confirmed safe |
| `system("zywlctl -i ra0 wifi_restart set M2_RECV")` @ `0x47d980` | constant | — | confirmed |

`wappctrl` is a CLI client of `/tmp/wapp_ctrl` (`/tmp/hsctrl_%d` for hotspot); `libmapd_interface_client.so` is the
client side of `/tmp/mapd_ctrl`. Neither listens on the network. — confirmed

## 6. Q-024: who handles 802.11k Neighbor Report Requests?

wapp never claims them. Its only RRM commands are cmd 1 (enable) and cmd 5 (beacon-request parameters), both sent
through the WEXT OID 0x94c and not used in NL80211 mode. It never sends cmd 8 (the driver's "handle neighbor request in
daemon", `rrm_MsgHandle`), has no nl80211 equivalent, and has no event case for a STA's Neighbor Report Request. The
runtime hostapd configs contain no `rrm_neighbor_report`. So `RRM_PeerNeighborReqAction` in mt_wifi.ko keeps handling
the requests and **F-2003 stays reachable as described on page 18**. — confirmed (wapp) / likely (no other daemon;
hostapd binary not disassembled for this).

## 7. Hardening of the binary

ET_EXEC (**non-PIE**, fixed addresses), full RELRO (`BIND_NOW`), non-executable stack, stack canaries
(`__stack_chk_fail`), compiler-inserted `brk #1000` traps on overlapping `memcpy` and on some fixed-size stack copies,
**no FORTIFY** (`*_chk` imports absent). Runs as root (F-1801). — confirmed (`llvm-readelf`/`llvm-nm`)

## 8. Fix recommendations

1. Never build shell commands from WPS/1905 credentials: replace both `system("mwctl … %s")` (F-1407) and the `sed`
   writer (`0x482fac`) with direct file I/O / nl80211 / `execve` argv; reject `'`, `"`, `\n`, `;`, `` ` ``, `$` at
   minimum.
2. Pass the nl80211 attribute length to every event handler and check inner lengths against it.
3. MSCS: bound `desc_len` by the remaining frame; QoS action: require `frm_len ≥ 0x1e` before reading the header.
4. Fix `wapp_openwrt.sh` (missing `l1dat`) or drop it; do not start wapp when EasyMesh, DPP and hotspot are all off.
5. Keep `DppEnable` off unless DPP is used; audit `wdev_handle_dpp_action_frame` before enabling DPP.

## 9. Safe read-only checks on the live device

`ps w | grep wapp` · `cat /proc/$(pidof wapp)/cmdline | tr '\0' ' '` · `ls -l /proc/$(pidof wapp)/fd` ·
`netstat -lnptu | grep wapp` (expect nothing) · `grep wapp /proc/net/unix` · `ls -l /tmp/wapp_ctrl /tmp/wapp_server` ·
`cat /etc/wapp_main_inf.conf /etc/wapp_ap.conf` · `grep -iE 'DppEnable|MapMode' /etc/wireless/mediatek/mt7990.b*.dat` ·
`ls -l /data/map_cfg_agent_bh_profile.txt` (existence only; do not print).

## 10. Findings (proposed ledger lines)

- **F-2901** — wapp runs by default as `wapp -d1 -v2 -iNL80211` (no interface args; `/sbin/l1dat` missing). In NL80211
  mode MBO/OCE/ANQP/Hotspot init, the BTM/ANQP event path and wapp's RRM/WNM enabling are skipped; MAP off; DPP context
  allocated but controller not started; no TCP/UDP listener (matches F-905). — confirmed (code/config), live state not verified
- **F-2902** — No IAPP code in wapp or elsewhere in the rootfs: the CVE-2024-20017 path is absent, although the source
  (Nov 2023) predates the fix. — confirmed (absence); CVE details own knowledge
- **F-2903** — Second shell sink on the WPS backhaul-credential path: `0x484b08` → `0x482fac` runs
  `sed -i 's/…/KEY=<SSID|PSK>/g' /data/map_cfg_agent_bh_profile.txt` via `system()`; a single quote breaks out; persists
  to /data; runs before the checks that gate F-1407; needs agent/extender backhaul WPS. — confirmed code / guess reachability
- **F-2904** — MSCS/QoS action frames from an associated client reach wapp; `0x496114` copies the descriptor length
  without a frame-length check (heap over-read ≤ ~250 bytes into a bounded global, forwarded only to mapd) and
  `0x496b8c` lacks a minimum-length check. No out-of-bounds write found. — likely, low
- **F-2905** — Other over-the-air event parsers are bounded (probe capped by the driver at 200, assoc ≤ 0x400, beacon
  report ≤ 0x400, NR list ≤ 128); all trust driver-set inner lengths because `genl_event_handler` passes no attribute
  length. DPP and CoSR handlers are gated off and not fully audited. — confirmed / likely
- **F-2906** — Q-024: wapp does not take over Neighbor Report Requests (no RRM cmd 8, no NR-request event, hostapd not
  configured for RRM) → the driver handles them; F-2003 reachability unchanged. — confirmed (wapp) / likely (overall)
- **F-2907** — wapp control plane is local only (`/tmp/wapp_ctrl`, `/tmp/wapp_server`, netlink); binary non-PIE, full
  RELRO, NX, canaries, overlap traps, no FORTIFY; not respawned by procd after a crash. — confirmed / likely
