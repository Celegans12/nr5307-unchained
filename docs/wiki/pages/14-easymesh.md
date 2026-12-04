# 14 — EasyMesh / IEEE 1905 stack: what runs, what listens, what can go wrong

Firmware V1.00(ACJG.1)NR53_b17D0430. **Static analysis only**, 4 Dec 2026 (no contact with the device).
Coordinated disclosure pending: memory-safety items below are described at the level of function/address and
reasoning only; no PoC frames were built or sent.

Sources: `decompiled/all/{p1905_managerd,wapp,mapd,libzy1905.so,zy1905App,bs20}.c`, `decompiled/libzywl_001_qtl.so.c`,
`decompiled/zywifid.c`, `decompiled/libzcfg_be.so.c`, disassembly of `firmware_fs/rootfs/usr/bin/p1905_managerd`
(`llvm-objdump-21`), `firmware_fs/rootfs/etc/{init.d,rc.d,config/wapp,map/}`, `firmware_fs/rootfs/lib/wifi/wifi_services.lua`,
`firmware_fs/rootfs/usr/bin/{wapp_openwrt.sh,EasyMesh_openwrt.sh}`, runtime copies in `firmware_fs/runtime/etc/map/`.
Function names in `p1905_managerd` are stripped; names below come from the daemon's own debug strings
(`"[1905Daemon][%s] ","<name>"`) and are given with the Ghidra address.

Confidence: **confirmed** = seen in code/config/disassembly; **likely** = strong code evidence, not run;
**guess** = plausible, not checked. Secrets (Wi-Fi PSK, SSID, AL MAC) are deliberately not reproduced.

## 1. What starts, and when (Q1)

| Component | Started by | Condition | Confidence |
|---|---|---|---|
| `wapp` (MediaTek Wi-Fi app daemon) | `/etc/rc.d/S80wapp` → `init.d/wapp` → `wapp_openwrt.sh` → `wapp -d1 -v2 -c<ifs> -iNL80211 &` | uci `wapp.wapp.enable=1` (factory and runtime) → **runs by default** | confirmed (script), runtime not verified |
| `wapp`, `p1905_managerd`, `mapd`, `zyMAPSteer`, `mapfilter.ko` | `zyqtl_EasyMesh_setup` @ `0x115194` in `libzywl_001_qtl.so` (called by zywifid) | function returns right after `iwpriv … mapEnable 0` when the enable flag is false; only when true does it `insmod mapfilter`, start `zyMAPSteer -b 1`, `wapp`, `p1905_managerd -r0 -f /etc/map/1905d.cfg -F /etc/map/wts_bss_info_config`, `mapd -I /etc/map/mapd_cfg -O /etc/mapd_strng.conf` | confirmed (code) |
| same, via MediaTek's Lua path | `wifi_services.lua` → `/etc/init.d/easymesh start` (→ `EasyMesh_openwrt.sh`) | only if the first card's `.dat` has `MapMode` ≠ 0; runtime `.dat` has `MapMode=0`. `init.d/easymesh*` have no `START=` and are not in `rc.d` | confirmed |
| `zyMAPLog`, `zy1905App`, `1905ctrl`, `mapd_cli` | one-shot CLIs (zcfg back end, zhttpd, `.zwd.sh` debug script) | on demand | confirmed |
| `bs20` | only killed (`zyqtl_EasyMesh_stop`); no start string found | — | likely not used |

Net: with `X_ZYXEL_EasyMesh.Enable=false` (state at dump time, see 08-wifi §5) **only `wapp` should be running**;
`p1905_managerd`/`mapd`/`zyMAPSteer` should not. `zyqtl_EasyMesh_stop` @ `0x1150c4` also `killall wapp`, so wapp may be
absent too if zywifid calls stop at boot — **guess**, check live. Even with EasyMesh off, zywifid still regenerates
`/etc/map/1905d.cfg` as controller (`map_root=1`, `map_agent=0`, `br_inf=br0`, `lan=eth0`,`eth1`, `map_ver=R3`) and
`/etc/map/wts_bss_info_config` (fronthaul SSID + plaintext PSK) — confirmed (runtime files).

## 2. Sockets and reachability (Q1)

| Daemon | Socket | Confidence |
|---|---|---|
| `p1905_managerd` | `socket(AF_PACKET, SOCK_RAW, 0x893a)` bound per interface in `cmdu_init` @ `0x407690`; recv buffer 0x5000; also an LLDP (0x88cc) raw socket; Unix control socket `/tmp/1905ctrl` | confirmed |
| `mapd` | Unix datagram `/tmp/mapd_ctrl`; talks to wapp at `/tmp/wapp_ctrl` | confirmed |
| `wapp` | Unix `/tmp/wapp_ctrl`, `/tmp/wapp_server`; netlink (`socket(16,3,0)` and proto 27); `AF_PACKET` sockets for ETH_P_IP/ETH_P_ARP (client IP tracking); **TCP 7871** (`0x1ebf`, DPP controller/relay, `bind(INADDR_ANY)`) only when DPP is configured | confirmed (code); 7871 not in the live netstat of F-905 → not active |
| `libzy1905` | no listener; UDP socket only for `SIOCGIWFREQ` ioctl | confirmed |

No TCP/UDP port belongs to the mesh stack in the default state (F-905 matches). 1905 is pure L2: anything that can put an
Ethernet frame with ethertype 0x893a onto `br0` (LAN ports, and every Wi-Fi BSS bridged into `br0`) reaches
`p1905_managerd` when it runs. 1905 frames are not routed, so WAN/cellular is out of reach. Whether the guest SSID is in
`br0` or isolated (separate bridge / ebtables / driver isolation) was not determined — **guess**: main Wi-Fi yes, guest
unknown.

## 3. CMDU / TLV parsing: memory-safety candidates (Q2)

Build note (confirmed): the MediaTek binaries are built with stack canaries and compiler-inserted checks that trap
(`brk #1000`) on overlapping `memcpy` and on copies into fixed-size stack objects that exceed their size (e.g. SSID copy
`if (0x21 < len) trap` in the beacon-metrics parser). Most TLV parsers carry explicit `"pre length check … fail"` tests.
So stack-buffer overflows tend to become crashes; heap copies are not covered by these traps.

Receive path: `cmdu_virtual_if_receive`/`cmdu_process` @ `0x40b968` → `cmdu_parse` @ `0x40b5b0` → fragment queue
(`insert_fragment_queue` @ `0x40c010`, `reassembly_fragment_queue` @ `0x40c218`) → `parse_cmdu_message` @ `0x420998`
(switch on message type; types > 0x0d other than 0x0e and outside 0x8000–0x8047 are dropped) → per-message
`parse_*_message` → per-TLV `parse_*_tlv`.

| # | Where | Reasoning | Confidence |
|---|---|---|---|
| M1 | `reassembly_fragment_queue` @ `0x40c218` (copy at ~`0x40c4a0`), buffer helper `FUN_004568c8` | Total length of queued fragments is accumulated in a 16-bit value. When it passes `0x4ff8` the reassembly buffer is replaced once by a fixed **0x19000 (100 KiB)** buffer; after that nothing compares the running write pointer with the buffer size. Fragment IDs are a byte (up to 256 fragments of ~1.5 KB), so a fragmented CMDU of roughly 70+ full-size fragments would write past the 100 KiB heap buffer. Fragments are matched on (message type, MID, fragment id), not on source MAC, so fragments from different senders can also be mixed. | **likely** heap overflow (static; trigger not built) |
| M2 | `parse_beacon_metrics_query_tlv` @ `0x432c58`, length calc `0x432eb4`/`0x432ec4`, `memcpy` `0x432efc` | For each AP Channel Report the length byte `n` is checked only `n <= 0x3c`; the copy size is `(int)(n-1)` sign-extended. `n = 0` gives a size of `0xffffffffffffffff` → `memcpy` runs off the heap → SIGSEGV. Reached from `parse_cmdu_message` case 0x8011 (Beacon Metrics Query), no role check seen before the TLV parse. | **likely** DoS (arithmetic confirmed in disassembly) |
| M3 | `parse_bss_configuration_response_tlv` @ `0x435c90`, `parse_ap_autoconfig_wsc_message` @ `0x416298`, `parse_encrypt_settings_attr` @ `0x48cdf4`, `parse_tunneled_message` @ `0x41bbd8`, `cmdu_r3_handle` @ `0x41d158` | Contain `memcpy` with TLV-derived lengths; sampled paths have length checks, not fully audited. | guess (to audit) |
| M4 | `mapd` TLV consumers (AP capability, channel scan, metrics reports) | Not audited in this round. | — |

Other parsers sampled (`parse_unassoc_sta_link_metrics` style @ `0x4327d8`, channel count capped at 12; SSID ≤ 32) were
bounded — confirmed.

## 4. Onboarding and authentication (Q3)

- **No 1905 message authentication in practice** — `etc/map/1905_dpp_keys.txt` (netAccessKey, CsignKey, connector) is
  empty in both factory and runtime copies, so EasyMesh R3 1905-layer encryption/MIC (only negotiated after DPP
  onboarding) cannot be in use. — confirmed (file), likely (effect).
- **Credential disclosure to any LAN host (when EasyMesh is enabled)** — on the controller, `cont_handle_autoconfig_wsc`
  @ `0x495df8` answers a WSC M1 from any AL MAC by looking up/creating the agent entry and sending M2
  (`create_wsc_msg_M2` @ `0x48e6e4`, `create_all_m2s` @ `0x493b14`). The only gate seen is the optional
  "block BSS configuration" agent-count limit. M2 carries the fronthaul and backhaul SSID/PSK in WSC Encrypted Settings,
  encrypted with a key derived from the requester's own DH exchange — so a passive sniffer learns nothing, but a host that
  pretends to be an agent decrypts its own M2 and obtains the Wi-Fi and backhaul passphrases. This is the known EasyMesh
  R1/R2 Ethernet-onboarding design property, not a parser bug. — likely.
- **Zyxel vendor commands (reboot / factory reset / FW control)** — `p1905_managerd` hands Zyxel-OUI vendor TLVs
  (`zyMAP1905_parse_vendor_specific_type_tlv` @ `0x430e4c`) to `libzy1905` `zyMAP1905_VendSpecMsg_handle` @ `0x11bcc0` →
  `handleZyVendSpecMsg` @ `0x111f98`. Reboot (`FUN_0010c6f4` → `zyReboot` @ `0x116774`, `system("reboot")`) and
  reset-to-default (`FUN_0010edc4` → `zyResetToDefault` @ `0x1168e8`, zcfg reset) check only that the target AL MAC in the
  payload equals the device's own (the AL MAC is broadcast in every topology discovery) and the `EnableReboot` flag.
  `initDevConfig` @ `0x104e80` sets that flag to **0 for Role=Controller** and **1 for Role=Agent**. So this unit (controller)
  refuses; the same firmware configured as agent/extender reboots or factory-resets on an unauthenticated LAN frame.
  — confirmed (code). If `/tmp/.zy1905_conf` is missing the role keeps its default value — guess.
- **Steering / config from LAN** — runtime `map_agent=0` means no local agent consumes Client-Steering or
  BSS-config requests on this unit — guess (not traced into mapd).

## 5. Command-execution sinks fed by network data (Q4)

| Sink | Input | Assessment | Confidence |
|---|---|---|---|
| `wapp` `wdev_bh_sta_connect_wsc_profile` @ `0x446690` | SSID and passphrase of a WPS credential (`wdev_handle_wsc_config_write` @ `0x446cdc`, after the backhaul STA `apcli*` completes WPS) | built into `mwctl <if> set ApCliSsid=%s` / `ApCliWPAPSK=%s` **without quoting or escaping** and run with `system()` as root. A rogue WPS registrar AP could supply an SSID such as `x;cmd`. Only reachable when the router acts as agent/extender and WPS backhaul onboarding is triggered. | sink confirmed, reachability guess |
| `wapp` `map_config_wireless_setting_msg` @ `0x469670` | SSID/WPAPSK/AuthMode from 1905 BSS config | SSID/PSK pass through `FUN_00464aa8` which escapes `" \ $ \`` before `echo "%s=%s" >> file`; other keys are from fixed value lists. The escaper's bounds handling (writes 2 bytes when one slot is left) looks off by one. | confirmed safe for injection; off-by-one guess |
| `wapp` `map_config_backhaul_connect_msg` @ `0x46decc`, `map_receive_addtional_bh_assoc_msg` @ `0x47389c`, `wapp_send_btm_rsp` @ `0x4897b4` | interface names, channel numbers, MACs | numeric/fixed formats | likely safe |
| `zy1905App` `2`/`10` | `argv[2]` → `/usr/bin/1905ctrl controller reboot|reset %s` via `system()` | no validation in zy1905App; callers (`zhttpd`, `libzcfg_be` `beHostsExtConfigLoad`) pass an AL-MAC string from the host table and only check it contains `:`. 1905 AL MACs are binary on the wire, so attacker control of that string is unlikely. | guess (low) |
| `libzy1905` `FUN_001164e0`, `getDeviceIP`, `output_ReturnValue` | `ps`/`ifconfig` output, numeric value | not network-controlled | confirmed safe |

## 6. Secrets at rest

- `/etc/map/wts_bss_info_config` (tmpfs, rebuilt by zywifid) holds the fronthaul SSID and **plaintext PSK** even with
  EasyMesh disabled — confirmed (runtime copy; file mode on the device not checked).
- `wapp` `get_pmk_by_peer_mac` writes a peer PMK to `/tmp/pmk.txt` — confirmed (code), trigger not traced.
- Factory `1905d.cfg` ships placeholder `emplus_client_id/secret` values (runtime file drops them) — confirmed.

## 7. Impact and fix recommendations (Q5)

Default state (EasyMesh off): the 1905 parser attack surface is **probably not exposed** because `p1905_managerd` is not
started; confirm live (§8). When a user enables EasyMesh (GUI "controller"), every device on LAN or main Wi-Fi can:
obtain the Wi-Fi and backhaul passphrases (§4), likely crash the 1905 daemon (M2), and possibly corrupt its heap (M1).
Units deployed as agents/extenders additionally accept unauthenticated reboot/factory-reset (§4) and expose the
WPS-SSID shell sink (§5).

Fixes for the vendor:
1. Reassembly: bound the running total against the allocated buffer, use 32-bit totals, cap fragment count, key fragments
   by source AL MAC.
2. Beacon Metrics Query: reject channel-report length 0 (and generally any `len-1` arithmetic on unchecked bytes).
3. Never build shell commands from SSID/PSK: replace `system("mwctl … %s")` with an ioctl/nl80211 call or `execve`
   with an argv array; at minimum reuse the escaper consistently.
4. Zyxel vendor commands: accept reboot/reset/FW only from the authenticated controller (R3 1905 security / DPP), not
   merely a matching AL MAC.
5. Ship EasyMesh R3 with DPP onboarding / 1905 encryption on, or restrict Ethernet onboarding to the WAN-side/backhaul
   port (`ob_wan_only`) or to a push-button window; filter ethertype 0x893a from guest BSSes.
6. Keep `wapp` (and its packet sockets) stopped when EasyMesh is off; keep PSKs out of world-readable tmpfs files.

## 8. Safe read-only checks on the live device

`ps w | grep -E 'wapp|p1905|mapd|zyMAP|bs20|zy1905'` · `cat /proc/net/packet` (protocol column `893a`/`88cc` and
interface index) · `cat /proc/net/unix | grep -E 'wapp|mapd|1905'` · `netstat -lnptu` (or `ss -lnptu`) ·
`lsmod | grep mapfilter` · `brctl show` and `ls /sys/class/net/br0/brif/` (is the guest BSS in br0?) ·
`ebtables -L` (listing only) · `cat /tmp/.zy1905_conf` (role) · `ls -l /etc/map/ /tmp/pmk.txt` (permissions, do not
print contents) · `grep -E 'MapMode|MapEnable' /etc/wireless/mediatek/mt7990.b*.dat` · `uci get wapp.wapp.enable`.
