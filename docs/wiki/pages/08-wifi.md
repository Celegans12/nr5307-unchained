# 08 — Wi-Fi (MediaTek MT7990): why it runs as Wi-Fi 6, and what is really in there

Firmware V1.00(ACJG.1)NR53_b17D0430. Analysed offline on 4 Dec 2026 (answers Q-009).
Sources: `firmware_fs/rootfs` (factory files), `firmware_fs/runtime/etc` (files generated on the running unit),
live config `artifacts/r2_data/p43_user_data/xdata/zcfg_config.json`, factory config
`artifacts/round1_sysconfig/zcfg_config.json`, logs `artifacts/r2_data/xlog_extracted/`, and new Ghidra decompiles
`decompiled/zywifid.c`, `decompiled/libzywl_001_qtl.so.c`, `decompiled/libql_wifi_api.so.c`.
SSIDs, Wi-Fi keys and MAC addresses are deliberately left out.

Confidence: **confirmed** = seen in code/config; **likely** = strong string evidence; **guess** = plausible, not checked.

## 1. How a Wi-Fi setting reaches the radio

```
GUI (app.js) --DAL oid=wlan--> libzcfg_fe_dal  X_ZYXEL_Wireless_Mode "11anacax" -> OperatingStandards "a,n,ac,ax"
   -> zcmd / libzcfg_be (WiFi.Radio.i)  -> zywifid (S55zywifid, respawned by zywifid_run.sh)
   -> libzywl_001_qtl.so ("zyqtl_*", Zyxel's driver module for the Quectel/MediaTek platform)
   -> writes /etc/wireless/mediatek/mt7990.b0.dat (2.4 GHz) and mt7990.b1.dat (5 GHz)
   -> mt_wifi.ko / mt7990.ko read them; hostapd (wpad) does auth; wapp/mapd/1905d for EasyMesh
```

Because `/etc` is a tmpfs rebuilt every boot (F-005), the .dat files are regenerated from the zcfg data model each
boot; hand edits to them do not survive.

## 2. Radio hardware

| Item | Value | Confidence | Evidence |
|---|---|---|---|
| Chip | one MT7990 card (`INDEX0=MT7990`), driver `mt_wifi.ko` + `mt7990.ko option_type=6` (also `mt7991.ko`, `mtk_wed`, `wifi_md_coex`) | confirmed | `etc/wireless/l1profile.dat`, `etc/modules.d/6*` |
| Bands in use | **two**: 2.4 GHz (`ra0`, band 0, `mt7990.b0.dat`) and 5 GHz (`rai0`, `mt7990.b1.dat`) | confirmed | profile `mt7990.1.dualband.dat` lists only `BN0` and `BN2` |
| 6 GHz | not present / not used. `rax0`, `apclix`, `meshx`, `dev02` exist in `l1profile.dat` only because the MediaTek SDK template is tri-band | confirmed (not configured), likely (no hardware) | dual-band profile; only two `WiFi.Radio` objects in live config; EEPROM image `etc/wireless/mediatek/e2p` header byte 2 = `0x00` like `e2p.dualband.ePA` (the tri-band sample has `0x02`) |
| Streams | profile sets `HT_TxStream=4`, `HT_RxStream=4`, `CCKTxStream=4` on both bands → **4x4 on 2.4 GHz and 4x4 on 5 GHz** | likely (value is hard-coded by Zyxel, `zyqtl_*` writes `"4"` for radio 1 and 2; physical antenna count not checked) | runtime `mt7990.b0/b1.dat`; `libzywl_001_qtl.so.c` near `HT_TxStream` |
| Interfaces | `ra0..ra3` (2.4 GHz, `BssidNum=4`), `rai0..rai4` (5 GHz, `BssidNum=5`), client/backhaul `apcli0`/`apclii0` | confirmed | runtime .dat, `etc/map/1905d.cfg` `bss_config_priority` |
| Live state (4 Dec) | 5 GHz on, auto channel (`AutoChannelSelect=3`), `VHT_BW=2` + `EHT_ApBw=3` = 160 MHz, DFS on; 2.4 GHz radio `RadioOn=0` because its main SSID is disabled in the live config | confirmed | runtime .dat, live `zcfg_config.json` |

MT7990's marketing class (for example "BE7200") was not checked in the firmware: **guess**.

## 3. Why only Wi-Fi 6 (no 802.11be / EHT)

It is **not** the driver and **not** a single .dat switch: three Zyxel layers each leave EHT out.

1. **The .dat generator never writes an EHT mode (confirmed).** `zyqtl_set_wifi_phymode()` in
   `libzywl_001_qtl.so` maps the radio mode code to MediaTek `WirelessMode`. The highest values it can produce are
   `16` (b/g/n/ax, 2.4 GHz) and `17` (a/n/ac/ax, 5 GHz). There is no branch for 22/23 (EHT). The runtime files show
   exactly `WirelessMode=16` and `WirelessMode=17`.
2. **zywifid has no "be" standard (confirmed).** `zywifid.c` turns `OperatingStandards` into that mode code; it knows
   `"b,g,n,ax"`→0x11 and `"a,n,ac,ax"`→0xd and nothing with `be`. Neither `zywifid` nor `libzcfg_be.so` contain a
   `",be"` string. The front end (`libzcfg_fe_dal.so`, `editWifi...` ~line 85850) does accept `11bgnaxbe`/`11anacaxbe`
   and stores `"b,g,n,ax,be"` / `"a,n,ac,ax,be"`, but the back end has no mapping for it (an unknown string leaves the
   previous mode code in place — likely; for 5 GHz an unmatched code would fall to `a/n/ac` in `zyqtl_set_wifi_phymode`).
3. **The GUI hides it (confirmed).** app.js deletes the `11bgnaxbe` / `11anacaxbe` options and all MLO panels unless
   `guiFlag.SupportMLO` is true. zhttpd hard-codes that flag: `json_object_object_add(.., "SupportMLO", json_object_new_boolean(0))`
   (`decompiled/zhttpd_full.c` line 17729, `FUN_0012da04`). It is not an Odido flag or a config value.
4. **MLO is forced off (confirmed).** The generator writes `MldGroup=0` for every BSS, `EHT_ApEmlsr_mr*=0`, and the
   profile has `MloV1=0`. `zyqtl_set_80211be_80211be_mlo()` exists but only rewrites `EHT_ApEmlsr_mr`.
   The `wifi_mlo` DAL oid that app.js calls is **not** in the DAL table (`artifacts/round1_web/daltable.txt`, 105
   handlers; no `mlo` string in `libzcfg_fe_dal.so`), so that GUI code would get no handler.
5. **hostapd side:** Zyxel's hostapd-config writer has `hapd_get_ieee80211n/ac/ax` but no `ieee80211be`. The shipped
   `wpad` itself knows `ieee80211be`/`eht_oper_chwidth`. (confirmed strings)

What the hardware/driver can do (confirmed): `mt_wifi.ko` is built with EHT and MLO (`EHT_ApBw`, `EHT_ApEmlsr_*`,
`MLO` messages, "wirelessmode must 22~27", 320 MHz strings). MediaTek's own sample profiles in the same folder run
EHT: `mt7990.b0.dat` `WirelessMode=22;22`, `mt7990.b1.dualband.dat` `WirelessMode=23` + `MldGroup=1`, `mt7990.b2.dat`
(6 GHz) `WirelessMode=24`, `EHT_ApBw=4` (320 MHz). Zyxel ships the `mt7990.ax.*` "Wi-Fi 6" variants alongside.
The runtime 5 GHz file already sets `EHT_ApBw=3`, which is ignored while the mode is HE.

### What enabling 11be would involve (description only — nothing was changed)

| Layer | Setting | Today | Wi-Fi 7 value |
|---|---|---|---|
| .dat 2.4 GHz (`mt7990.b0.dat`) | `WirelessMode` | 16 | 22 (b/g/n/ax/be) |
| .dat 5 GHz (`mt7990.b1.dat`) | `WirelessMode` | 17 | 23 (a/n/ac/ax/be) |
| .dat both | `EHT_ApBw` | 1 / 3 | 1 (40 MHz) / 3 (160 MHz) — already fine |
| .dat both, for MLO | `MldGroup` per BSS | 0 | same non-zero group on the 2.4 and 5 GHz BSS to be linked |
| profile `mt7990.1.dualband.dat` | `MloV1` | 0 | MediaTek-specific; meaning not verified (guess: legacy MLO variant, may stay 0) |
| .dat, MLO EMLSR | `EHT_ApEmlsr_mr` | 0 | 1 in MediaTek samples |
| hostapd config | `ieee80211be=1` | absent | needed for EHT IEs if hostapd builds beacons (likely) |
| GUI | `SupportMLO` | false (compiled into zhttpd) | would need a patched zhttpd or direct DAL/zcfg use |
| zcfg | `WiFi.Radio.i.OperatingStandards` | `b,g,n,ax` / `a,n,ac,ax` | `...,be` is accepted by the DAL but ignored by zywifid |

Because zywifid rewrites the .dat files on every boot and on every Wi-Fi change, a persistent change needs either a
patched `libzywl_001_qtl.so` (read-only squashfs under dm-verity, F-005) or a post-start hook that edits the .dat and
reloads the driver (our ZyEE hook from page 09 could do this). Untested; DFS/regulatory and Wi-Fi certification are
the likely reasons Zyxel/Odido left it off (guess).

**320 MHz is not possible on this unit:** 802.11be allows 320 MHz only in 6 GHz, and there is no 6 GHz radio.
The best Wi-Fi 7 gain here would be 4096-QAM and MLO across 2.4+5 GHz (likely).

## 4. 6 GHz and AFC

- `/usr/bin/AFC` (MediaTek AFC client package, `usr/lib64/opkg/info/AFC.list`) and `/etc/afc/location.cfg` are
  shipped. The config is MediaTek's untouched sample: test server `openafc-test.mediatek.io`, US FCC ruleset
  (`US_47_CFR_PART_15_SUBPART_E`), placeholder serial/ID and a California coordinate. — confirmed
- Nothing starts it: no init/rc script, wapp, mapd, zywifid or Zyxel library references `/usr/bin/AFC`. — confirmed
  (string search); it never runs, so it sends nothing — likely.
- `hostapd_rax0_MTK_MAP_6G.conf`, `radio_band=24G;5G;6G` in `1905d.cfg`, and 6G options in `mapd` config are SDK
  leftovers. — confirmed. No 6 GHz radio (section 2).

## 5. EasyMesh, steering, backhaul SSID, client limits

- Data model: `WiFi.X_ZYXEL_EasyMesh` = `Enable:false, DeviceRole:1` (1 = controller) in both factory and live
  config on 4 Dec. Runtime .dat files have `MapEnable=0`, `MapMode=0`, `BandSteering=0`. So EasyMesh was **off** on
  this unit at dump time, prepared as controller. — confirmed. (The "controller on" seen earlier in the GUI likely
  reflects the role, not the enable flag — guess.)
- MediaTek MAP stack is installed and configured as root/controller: `etc/map/1905d.cfg` (`map_root=1`,
  `map_agent=0`, `map_ver=R3`, `bh_type=eth`), `mapd` with `SteerEnable=1`, `CentralizedSteering=1`,
  `NetworkOptimizationEnabled=1`, `APSteerRssiTh=-54`, `ChPlanningEnable=1`. Zyxel adds its own steering daemon
  `zyMAPSteer -b 1` (string in `libzywl_001_qtl.so`). — confirmed (config), likely (when it runs).
- **Hidden backhaul SSID:** `WiFi.SSID.9` on the 5 GHz radio with `X_ZYXEL_Attribute=2` (zywifid labels
  attribute 2 as "Backhaul"), `SSIDAdvertisementEnabled=false`, WPA2-Personal only. It appears in the runtime
  5 GHz .dat as the 5th BSS (`HideSSID=...;1`, `AuthMode` WPA2PSK). It is the EasyMesh backhaul BSS that extenders
  (agents) join; it is written into hostapd as `multi_ap_backhaul_ssid` / `multi_ap_backhaul_wpa_passphrase`
  (`hapd_get_multi_ap_backhaul_*`). Its key is stored in the config and is not reproduced here. — confirmed.
  Disabled in the data model (`Enable:false`), although the BSS slot is always written to the .dat (beaconing state
  not checked live).
- **Client limit:** `MaxAssociatedDevices=32` per access point (per SSID), written as `MbssMaxStaNum=32;32;...`.
  It is per BSS, not per radio. — confirmed. A radio-wide cap was not found (guess: driver default).
- `X_ZYXEL_OneSSID.Enable=true` (same SSID on both bands) — confirmed.

## 6. Wi-Fi issues visible in code and logs

- Hard-coded values in the generator: 802.1X `RADIUS_Server=192.168.7.203` and a fixed placeholder `RADIUS_Key`
  (802.1X is off, `IEEE8021X=0`, so no effect) — confirmed. `PMFMFPR=0` (PMF optional, not required) and
  `HT_DisallowTKIP=1` — confirmed.
- `TWTSupport=0` (Target Wake Time off; can affect battery-saving clients) — confirmed in runtime .dat.
- `zywifid_run.sh` restarts zywifid forever (2 s delay) with argument `auto` after a crash — confirmed.
- `zyqtl_blockSTAs_during_reboot_reload` uses the ACL to block stations during reload — a deliberate short
  disconnect on every Wi-Fi change — confirmed.
- Driver string "BW_320 NOT support in hostapd yet" (MediaTek SDK limitation) — confirmed string.
- Logs 29 Nov–4 Dec (118 xlog files): only `rai0` activity, normal associate/disassociate of five stations, no
  driver errors or radio resets. TR-069 floods `lanDevWlanCfgAssocDevObjGet ... Fail` (1,392 lines) — cosmetic,
  likely. The forum's Wi-Fi-drop fix in b17 could not be tied to a specific change: no release notes in the image,
  and we have no older firmware to diff (F-004) — open.

## 7. Open points

- Physical antenna count and whether the 2.4 GHz front-end really is 4x4 (check the board or `iwpriv ra0 stat`).
- Live check of the actual `WirelessMode`/`PhyMode` (`mwctl ra0 show ...`, `iwpriv rai0 get_phymode` style
  read-only commands) and whether the backhaul BSS beacons.
- Whether a .dat edit + driver reload gives a working EHT link with a Wi-Fi 7 client (requires a change — not done).
