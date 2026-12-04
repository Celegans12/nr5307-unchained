# 18 — MediaTek Wi-Fi driver (mt_wifi.ko): over-the-air attack surface

Firmware V1.00(ACJG.1)NR53_b17D0430, `lib/modules/5.4.238/mt_wifi.ko` (aarch64, symbols present, "license=Proprietary").
Static analysis only, 4 Dec 2026 (round 8): Ghidra output `decompiled/all/mt_wifi.ko.c` plus `llvm-objdump-21` (WSL) to
check the key branches in the machine code. **Nothing was sent to the device or over the air.** Disclosure pending.

Address convention: addresses are Ghidra's (module loaded at `0x100000`); `llvm-objdump` shows the same instruction at
address − `0x100000` (for example Ghidra `0x388644` = objdump `0x288644`).

Confidence: **confirmed** = seen in decompiled code and checked in the disassembly; **likely** = code clear, reachability
depends on runtime state not visible offline; **guess** = plausible, not checked.

## 1. Context that decides reachability

| Item | Value on this unit | Source |
|---|---|---|
| Who parses management frames | the driver itself (`PeerProbeReqSanity`, `PeerAssocReqCmmSanity`, `PeerBeaconAndProbeRspSanity`, action dispatchers); hostapd/wpad is only told the result | code |
| PHY mode | HE only (`WirelessMode=16/17`), `MldGroup=0` (F-805/F-806) | runtime `mt7990.b1.dat` |
| 802.11k (RRM) | **on**: `RRMEnable=1` on every BSS | runtime .dat |
| PMF | optional (`PMFMFPC=1`, `PMFMFPR=0`) → a client that does not negotiate PMF can send unprotected action frames | runtime .dat |
| FT (802.11r) | off (`FtSupport=0`) | runtime .dat |
| WPS | off (`WscConfMode=0`); WPS IEs in probe requests are still parsed | runtime .dat, code |
| Auth | WPA2-PSK; driver has its own SAE code (`sae_handle_auth`), only used for SAE AKMs | .dat, code |
| EHT/MLO parsing | **not gated by the PHY mode**: Multi-Link and EHT elements are parsed in beacons, probe and assoc requests even when the AP runs HE | code (`eht_get_ies` @ 0x49a580 is called for every element 255) |

## 2. Most exposed parsers

| Parser (frame) | Function @ address | Length checks | Verdict |
|---|---|---|---|
| Beacon from any AP in range (idle sync FSM, state 0 / msg 6, and scan results) | `LAB_002f4c4c` (idle beacon handler), `sync_fsm_peer_response_scan_action` @ 0x2f2adc → `PeerBeaconAndProbeRspSanity` @ 0x26a108 | Element walk bounded by frame end; Multi-Link element defragmented up to 0x4a8 bytes (`defragment_information_element` @ 0x49a020, checked) | **Heap overflow in the Multi-Link per-STA profile defragmentation, see F-2001** |
| Multi-Link element (beacon, AP-MLD assoc, client side) | `parse_multi_link_ie` @ 0x2cf320 → `defrag_multi_link_per_sta_profile` @ 0x2ceb98 → `parse_multi_link_per_sta_profile` @ 0x2cee10 | Size guard before defrag never counts anything (below); defrag has no destination limit; final per-STA copy checks only against the source length | **broken (F-2001, F-2002)** |
| Same pattern, client side | `sta_parse_multi_link_ie` @ 0x27743c | identical guard | broken, only reachable in client (apcli) mode — not used here |
| RRM Neighbor Report Request (action cat 5/4) from an associated client | `PeerRMAction` @ 0x1fe590 → `RRM_PeerNeighborReqAction` @ 0x388520, `RRM_PeerNeighborReqSanity` @ 0x38a530 | SSID subelement length not limited to 32 | **1-byte stack write out of bounds, see F-2003** |
| Probe request | `PeerProbeReqSanity` @ 0x26bf60 | SSID ≤ 32; WPS IE total ≤ 512 (fixed vs old MTK code); VHT len ≥ 12; HT ≥ 26; walk bounded by frame end | OK; small over-reads (Interworking HESSID copies 6 bytes when len 4–6; short-SSID/FILS ext reads 4 bytes without length check) — read only |
| Probe request vendor IEs | `OceParseStaOceIE` @ 0x37faec, `parse_mtk_tlv1_vendor_ie` @ 0x2b0d70, `WscCheckPeerDPID` @ 0x3cd6e4 | sub-attribute length not checked against IE length | over-read only (memcmp / flag writes); no write found |
| (Re)association request | `PeerAssocReqCmmSanity` @ 0x2dffbc | SSID ≤ 32, rates ≤ 12/13, supported channels capped at 64, ext-cap capped at 12, HT = 26, VHT cap = 12, VHT op = 5, RM-cap = 5, HT op = 22, RIC total ≤ 0xfe, OWE DH < 0x84 | Mostly sound; **RSN / WPA / OSEN / RSNXE copies `len+2` (≤ 257) into 255-byte fields → 2-byte overflow inside the struct, F-2004** |
| FT element in assoc | `FT_FillFtIeInfo` @ 0x359e0c | every sub-element bounded to its destination | OK (sub-element vs IE length not checked → over-read only) |
| MBO / OCE in assoc | `MboParseStaMboIE` @ 0x37d1c8, `MboParseStaNPCElement` @ 0x37cde0, `OceParseStaAssoc` | NPC list ≤ 16, total ≤ 0x31 entries | OK; signed-length quirk (len ≥ 0x83 gives a negative count, adds 0x80 to `npc_num`) — guess, low |
| MSCS descriptor (ext 88) | `QoS_parse_mscs_descriptor_ies` @ 0x28e810 | length checks, stack canary | OK |
| HE caps (ext 35/59) | `parse_he_assoc_req_ies` @ 0x493c98 | min length | OK |
| EHT caps / op (ext 106/108) | `eht_get_ies` @ 0x49a580 | fixed-size copies behind length checks | OK |
| Authentication | `ap_peer_auth_req_at_idle_action` @ 0x2e67b0, `PeerAuthSanity` @ 0x26bbb0 | challenge copied as fixed 0x80 bytes; SAE rejected-groups ≤ 12 | OK (SAE not active here) |
| EAPOL-Key msg 2 (driver 4-way) | `PeerPairMsg2Action` @ 0x328900, `WpaMessageSanity` @ 0x326d60 | key data 1–255 into a 255-byte buffer | OK; key-data length not checked against frame length → over-read |
| GAS initial request (public action 10) | `PeerPublicAction` @ 0x2005a4 → `ReceiveGASInitReq` @ 0x3627b8 | **query length (u16) not checked against frame length**: allocates `len+0x11`, copies `len` from the frame and forwards to user space | over-read of up to 64 KiB kernel memory to the Hotspot daemon (F-2005); only if GAS/Hotspot or DPP is on — likely off here |
| BlockAck, SA Query, WNM | `peer_addba_req_action`, `PMF_PeerSAQueryReqAction`, `PeerWNMAction` | no length-driven copies found | reviewed lightly, nothing found |

### 2.1 F-2001 in detail (Multi-Link per-STA profile)

`parse_multi_link_ie` allocates a **0x240-byte (576) heap buffer** for a fragmented per-STA profile, then runs a
guard meant to sum the lengths of the following Fragment subelements (ID 254) and refuse more than 0x240.
In the machine code (objdump `0x1cfaa4`–`0x1cfb34`) the guard starts at offset 0 and reads the byte at
`profile + total*3`; on the first pass that is the per-STA profile's own ID (0), which is never 254, so the loop
exits with `total = 0` and the check `total <= 0x240` always passes. `defrag_multi_link_per_sta_profile` then copies
the 257-byte leading subelement and every following fragment until the end of the Multi-Link element, with no
destination limit.

- The Multi-Link element itself may be up to 0x4a8 (1192) bytes after element-level defragmentation (that limit is
  enforced). A per-STA profile can therefore grow to about 1,170 bytes → about 600 bytes past the 576-byte buffer.
  With kmalloc rounding (576 → 1024-byte slab, Linux 5.4 SLUB) roughly 150 attacker-chosen bytes land in the
  neighbouring heap object.
- Second copy: `parse_multi_link_per_sta_profile` then copies `profile_len − sta_info_len` bytes into a 0x240-byte
  per-link slot (3 slots of 600 bytes, link id ≤ 2 is checked) without comparing to 0x240 → for link id 2 it writes
  up to ~0x26c bytes past the 0x724-byte result struct (F-2002). In the beacon path that struct ends exactly at the
  end of the 0x2248-byte `ie_list` allocation (page-backed, so the slack absorbs it — likely harmless there).
- **Beacon trigger:** `PeerBeaconAndProbeRspSanity` calls `parse_multi_link_ie` when any Multi-Link element in the
  beacon is of type 2 (reconfiguration, `ml_reconfig_ie_check` @ 0x2cf2e8) and a second Multi-Link element is present
  (the parser is pointed at the second slot). Element-level fragments (ID 242) are honoured because the beacon path
  passes the frame end to `eht_get_ies`.
- The AP-mode idle beacon handler calls the parser for every beacon on the operating channel unless two adapter flags
  are set (`+0x136a7cc` bit 0, `+0x136b8f8`; = ATE/test mode, off in normal use — §7.1). Scan results (ACS, `AutoChannelSelect=3`,
  site survey) take the same path. Whether the MT7990 receive filter passes other BSSes' beacons up to the driver in
  AP mode is not visible offline (it normally does for OBSS protection) → reachability **likely**.
- Pre-authentication, zero-click, from any transmitter in radio range; independent of WPA2 key and of Wi-Fi 7 being
  off. Impact: kernel heap corruption → at least a crash/reboot; code execution not assessed (no exploit work).

### 2.2 F-2003 in detail (RRM Neighbor Report Request)

`RRM_PeerNeighborReqSanity` returns a pointer to the SSID subelement and its length byte (0–255, only checked to fit in
the frame). `RRM_PeerNeighborReqAction` does `snprintf(buf33, 0x21, "%s", ssid)` and, if that returned ≤ 32,
`buf33[ssid_len] = 0` (objdump `0x288644`: `strb wzr, [x24, x0]`, `x24 = sp+0x87`, frame size 0xb0, canary at
`sp+0xa8`). An SSID starting with a 0 byte passes the snprintf check, so one **zero byte is written at any offset
33–255 past a 33-byte stack buffer**. Offsets 0x29–0x38 hit the caller's saved frame pointer / return address
(arm64 frame record at the caller's `sp`), above the canary, so the stack protector does not catch it; offsets
0x21–0x28 hit the canary itself (→ panic). Preconditions: client associated (open-system auth + association; no PSK
needed for WPA2), RRM on for that BSS (`RRMEnable=1` here), PMF not negotiated by the attacker, and the driver handling
neighbor requests itself (flag `+0x14e7d2` = 0; a daemon can claim them via `rrm_MsgHandle` cmd 8 — not checked which
daemon does). Impact: remote kernel crash (likely); a single zero byte in a saved LR/pointer makes more than DoS
hard (guess).

## 3. Local interfaces (iwpriv / ioctl)

- `rt28xx_ap_ioctl` @ 0x42b0f8 → `RTMPAPPrivIoctlSet` @ 0x121d00: copies the user string (`__check_object_size` + copy
  from user), splits `name=value`, dispatches to ~1,000 `Set_*_Proc` handlers. No `capable()` call in the module; the
  kernel's wireless-extensions core requires CAP_NET_ADMIN for SET ioctls (even command numbers), GET/SHOW (odd) are
  open to any local user (from kernel knowledge, not checked in this kernel's config).
- `strcpy`/`sprintf` remain in show/ATE/WSC-file helpers (index `sinks.tsv`: 136 sites in mt_wifi.ko, top
  `SetATEConTxETxBfInitProc` 17, `WscWriteConfToDatFile` 6). Not walked one by one.
- On this router every daemon already runs as root (F-1801), so iwpriv bugs only matter as root → kernel (persistence
  past dm-verity), or when a LAN-reachable injection lets an attacker choose an `iwpriv` argument (pages 07/17).

## 4. Mitigations seen

| Mitigation | State | Evidence |
|---|---|---|
| Stack protector | **on** (per-task canary at `sp_el0+0x420`), 697 functions in mt_wifi.ko | `__stack_chk_fail` import, prologues |
| Hardened usercopy | on | `__check_object_size` import |
| FORTIFY_SOURCE | **likely off** (no `fortify_panic` / `__*_chk` imports) | `llvm-nm -u` |
| Pointer authentication / BTI | not available on this CPU class (guess) | — |
| Element defragmentation limit | 0x4a8 for whole elements (correct) | `defragment_information_element` |

## 5. Comparison with public MediaTek Wi-Fi bug classes (own knowledge, not re-checked online)

- MediaTek's monthly security bulletins in 2023–2025 repeatedly list "WLAN AP/STA driver: out-of-bounds write due to
  missing/incorrect bounds check, remote, no user interaction" items. F-2001/F-2003 are the same class; whether either
  is already fixed upstream (in a newer SDK than this image) cannot be told offline.
- CVE-2024-20017 (`wappd`, IAPP handling, CVSS 9.8) shows the same SDK's user-space Wi-Fi daemons have had
  remote overflows; `wapp` ships on this unit (`decompiled/all/wapp.c`) and was not part of this review.
- The old public MTK code had a WPS-IE accumulation overflow in probe-request parsing; this build has the 512-byte sum
  check (`PeerProbeReqSanity`), i.e. that class is fixed here.

## 6. Open points

- ~~Meaning of the two adapter flags~~ resolved in §7 (ATE_ON). MT7990 firmware receive filter for foreign beacons: still unverified offline (§7.3 check).
- ~~Which daemon sets the RRM NR flag~~ resolved in §7.2: none.
- iwpriv `Set_*_Proc` handlers not reviewed individually. `mtk_wed.ko`, `mtk_warp.ko`, `conninfra.ko` were only
  checked for stack-protector use (1, 20, 18 sites); `mtk_hwifi.ko` was not reviewed. None of them was read for frame
  handling.

## 7. Reachability (Q-023/Q-024)

Round 11, 4 Dec 2026, static only (Ghidra C + `llvm-objdump-21`/`llvm-readelf-21` of `mt_wifi.ko`, scratch
`r11_drv`). Objdump addresses below = Ghidra − 0x100000 (−0x100018 for a few functions near 0x16a000).

**Correction to §2.1/§6:** the two gating fields are at **`ad+0x136a7cc`** and **`ad+0x136b8f8`/`ad+0x136b900`**
(objdump `0x1f4cbc`: `mov x1,#0x8000; movk x1,#0x136,lsl#16` = 0x1368000, then `+0x27cc` / `+0x38f8`), not
`+0x13627cc`/`+0x13638f8`.

### 7.1 Q-023 — F-2001 over the air in AP mode

| Point | Finding | Confidence |
|---|---|---|
| (a) The two flags | Together they are the driver's **ATE/test-mode check**: `ad+0x136a7cc` bit 0 = ATE "started" (`ATEInit` @ 0x15b864 writes it, value 0x100 at init); `ad+0x136b8f8 == 1` + `(*(ad+0x136b900))+0x848` bit 0 = the newer "service test" mode (`mt_serv_*` writes `+0x848`). The same pair appears in ~60 functions, mostly `MtCmdATE*`, `CmdETxBf*`, `MtCmdCfgOnOff`, so this is the usual `ATE_ON(ad)` macro. Zeroed in `RTMPAllocAdapterBlock`; nothing in the init scripts starts ATE (`iwpriv … ATE=ATESTART` / `ated`). In normal AP operation both are 0, so the handler does **not** return early. | confirmed (code) / likely (runtime) |
| Idle handler body | `LAB_002f4c4c` (objdump 0x1f4c4c), set for sync FSM state 0 and 3, message 6 (`sync_fsm_init` @ 0x2f7474). After the ATE check it tests `wdev+0x1c8 == 2` (STA). An AP wdev (type 1) goes **straight** to `PeerBeaconAndProbeRspSanity`, then `parse_he_bss_color_info`, the wdev ops at `+0x10/+0x18` (OBSS handling, guess), `BssTableSetEntry` and `SrMeshTopologyUpdateBcnRssi`. In other words the driver is built to parse every beacon it receives. | confirmed |
| Routing | `ap_dev_rx_mgmt_frm` @ 0x1429a8 lets beacons (0x80) through without a station entry → `MlmeEnqueueForRecv` → `APMsgTypeSubst` / `MsgTypeSubst` / `sync_fsm_msg_pre_checker` all map subtype 8 to machine 4 (sync), message 6. `ap_rx_mgmt_drop` only drops beacons when `ad+0x14e908 == 2`. The sync message checker (0x1f724c) drops only when the wdev is inactive. Probe responses (message 5) have no handler in state 0; they are parsed only during a scan (state 1) or a join (state 2). | confirmed |
| (b) Hardware RX filter | `MtfAsicSetRxFilter` @ 0x3f0d30 (input bit 10 → RFCR 0x800 = drop-other-BSS-beacon) has **no reference** in `.rela.text` or `.rela.data` (only `.eh_frame`). It is dead code, so the host never sets a beacon-drop filter and the default is whatever the MT7990 WM/WA firmware programs. The firmware default cannot be read from the driver offline. MediaTek AP firmware normally passes OBSS beacons up for ERP/HT protection, BSS-colour and SR, and the driver code above depends on receiving them. | confirmed (driver) / likely (firmware) |
| Other callers of the parser | 1. Idle beacon handler: **always active**. 2. `sync_fsm_peer_response_scan_action` @ 0x2f2adc: during scans. This unit has `Channel=0`, `AutoChannelSelect=3`, `ACSCheckTime=0` on b0/b1, so ACS runs at boot / interface-up only, not periodically. 2.4 GHz has `HT_BW=1` + `HT_BSSCoexistence=1`, so there is a 20/40 OBSS scan (`APOverlappingBSSScan`) at start-up. `BgndScanSkipCh` is empty and no periodic background-scan key is set. 3. `FUN_002f562c` (join, state 2): client mode only, `ApCliEnable=0`. 4. `RRM_BeaconReportHandler` @ 0x389740: parses the "reported frame body" from an associated STA's beacon report, but that subelement is ≤ 224 bytes, too small to reach the 576-byte per-STA buffer. **Not an F-2001 path.** | confirmed (code/config) |
| (c) EHT gate | None. In `PeerBeaconAndProbeRspSanity` the only condition before `parse_multi_link_ie` is `ie_list+0x110` bit 14 (objdump `0x16b38c`: `tbz w0,#0xe`), which `eht_get_ies` sets from the frame contents. `WirelessMode` 16/17 and `MldGroup=0` are never consulted. | confirmed |

**Verdict Q-023:** F-2001 is reachable over the air on this unit in its shipped AP configuration **if the MT7990
firmware forwards foreign beacons**. Every driver-side gate is open: ATE is off, the AP wdev goes straight to the parser,
and there is no EHT/MLO gate. The firmware RX filter is the only unverified link. Overall: **likely** (driver side
confirmed). Scan windows (boot ACS, 2.4 GHz OBSS scan) add a second path that does not depend on the idle filter.

### 7.2 Q-024 — F-2003 dispatch

- `PeerRMAction` @ 0x1fe590 calls `RRM_PeerNeighborReqAction` for action 5/4 when `wdev+0x2f09 == 1` (per-BSS RRM
  on). `RRMEnable=1;1;1;1` is set on b0 and b1 (live: F-3402). The handler also requires a MAC entry in state 2
  (associated, `+0x3f4`). — confirmed
- The daemon bypass `ad+0x14e7d2` is written **only** by `rrm_set_handle_nr_req_flag` @ 0x387ff8. Its only caller is
  `rrm_MsgHandle` cmd 8, reached through OID 0x94c in `RTMPAPSetInformation`. The only binary that sends OID 0x94c is
  `wapp` (cmd 1 rrm on/off, cmd 5 beacon-request parameters; page 24 §6). No binary sends cmd 8. The flag stays 0, so
  the **driver parses every Neighbor Report Request itself** (`snprintf`, then `buf33[ssid_len]=0`). — confirmed
- PMF: b0/b1 `PMFMFPC=1`, `PMFMFPR=0` (the unused `mt7990.ax.b2`/`b2` profiles have MFPR=1). A client that does not
  negotiate PMF can send the RM action unprotected. — confirmed (config; live F-3402)

**Verdict Q-024:** F-2003 is **reachable** by any station that can associate (WPA2-PSK: association completes before
the 4-way handshake, so the attacker does not need the PSK). Confidence: likely. The open caveat is whether class-3 action
frames are accepted before the port is authorised; the handler only checks association state.

### 7.3 Safe read-only device checks

- `grep -E 'RRMEnable|PMFMFP|AutoChannelSelect|ACSCheckTime|HT_BSSCoexistence|WirelessMode|MldGroup|ApCliEnable' /etc/wireless/mediatek/mt7990.b0.dat /etc/wireless/mediatek/mt7990.b1.dat`
- `iwpriv ra0 show rrminfo` and `iwpriv rax0 show rrminfo` (RRM state per BSS; the output may include the NR-by-upper-layer flag)
- `iwpriv ra0 get_site_survey` (reads the **cached** BSS table only; do **not** run `set SiteSurvey`, which transmits).
  Neighbour APs whose RSSI or entries change over time without a scan show that foreign beacons reach the idle
  handler (`BssTableSetEntry`), which answers the firmware-filter question.
- `iwpriv ra0 show scaninfo` (scan/ACS state)
- `ps w | grep -E 'ated|wapp'`, `cat /proc/$(pidof wapp)/cmdline | tr '\0' ' '` (expect no `ated`, meaning ATE is off)
- `dmesg | grep -iE 'HandleNRReqbyUplayer|ATE'` (only shows something if debug logging is already on; do not change
  `DebugLevel`)

### 7.4 Findings

- **F-3001** — The idle-beacon gate is `ATE_ON(ad)` (`+0x136a7cc` bit 0; `+0x136b8f8==1 && [+0x136b900]+0x848` bit 0). It is off in normal AP operation; the earlier offsets on this page were wrong by 0x8000. — confirmed / likely (runtime)
- **F-3002** — In AP mode every beacon handed to the driver goes ap_dev_rx_mgmt_frm → sync FSM msg 6 → `PeerBeaconAndProbeRspSanity`, with no station entry needed and no AP-specific filter. — confirmed
- **F-3003** — The host never programs a drop-other-BSS-beacon filter (`MtfAsicSetRxFilter` is unreferenced). The firmware default decides; probably pass-through. — confirmed / likely
- **F-3004** — Multi-Link parsing is gated only by frame contents (`ie_list+0x110` bit 14), not by WirelessMode/EHT/MldGroup. — confirmed
- **F-3005** — Extra scan exposure: boot-time ACS on both bands (`AutoChannelSelect=3`, no periodic re-check) and the 2.4 GHz 20/40 OBSS scan. The beacon-report path (`RRM_BeaconReportHandler`) is size-limited to ≤ 224 bytes and cannot trigger F-2001. — confirmed
- **F-3006** — The NR-request bypass flag (`+0x14e7d2`) can only be set by OID 0x94c cmd 8, which no shipped binary sends. The driver handles all Neighbor Report Requests; RRM is on and PMF is optional, so F-2003 is reachable from any associating station. — confirmed / likely
