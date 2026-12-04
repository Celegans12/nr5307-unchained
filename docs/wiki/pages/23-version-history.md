# 23 — Firmware version history (b7 → b9 → b11 → b17) and downgrade (Q-010)

Static comparison of the four genuine Odido images (signature-verified and decrypted, F-2601/F-2602). Nothing was
sent to the device. Labels: **[C]** confirmed (code/config/bytes), **[L]** likely (strings), **[G]** guess.
Credentials, keys and per-unit values are deliberately left out. Where something has a length or a hash, that is
noted instead of the value.

Evidence lives in `artifacts/fw_diff/analysis/`:
- `certs_all.txt` / `certs_all.py`: cert fields per partition
- `config_diff.txt`, `predef_diff.txt`, `romconv_diff.txt`: redacted JSON diffs
- `strings_diff/*.diff`: per-binary string diffs per step
- `strings_diff/preloader_strings_*.txt`
- `old_decomp/`: Ghidra output for the b7/b9 functions

The extracted trees are in WSL `~/fwx/<ver>/root`.

## 1. Timeline

| | b7D0528 | b9D0806 | b11D0326 | b17D0430 |
|---|---|---|---|---|
| Version string | V1.00(ACJG.0)NR53_b7D0528 | …ACJG.0…b9D0806 | …ACJG.0…b11D0326 | V1.00(ACJG.**1**)NR53_b17D0430 |
| Release date (`D`MMDD = preloader build stamp) [C] | 2024-05-28 | 2024-08-06 | 2025-03-26 | 2025-04-30 |
| Kernel 5.4.238 build / rootfs mtime (source epoch) [C] | 2024-02-27 | 2024-05-07 | 2024-10-02 | 2024-11-19 |
| TEE (ATF v1.6 **debug**) build tag [C] | `…b7D0430-dirty` | `…_0726_…b9-dirty` | `…b11D0121-dirty` | `…_0102_…b17-dirty` |
| Quectel SDK (`vendor_info` VERNO / BUILD_TIME) [C] | V1.8 P11 / 2023-12-21 | V1.10 P14 / 2024-03-26 | **same as b9** | V1.12 MD800 P31 / 2024-08-02 |
| Modem (md1img, MOLY.NR16.R2.MD800.MP.V25.2.) [C] | P18 (2023-12-28) | P31 (2024-03-06) | P31 (same build) | P47 (2024-07-09) |
| OpenWrt | 21.02.7 r0+770 | r0+841 | r0+886 | r0+1343 |
| OpenSSL | 1.1 | 1.1 | 1.1 | **3.0** |

So the "Dec 2023" and "Mar 2024" dates come from Quectel's SDK, not from Zyxel's builds. Zyxel's releases are spread
from May 2024 to April 2025. b11 reused b9's Quectel SDK and modem firmware. Every partition image differs by hash
between versions because everything was rebuilt (`<ver>/parts_sha256.txt`).

**Preloader change in b11** [C, strings]: Zyxel/Quectel compiled out the preloader's USB download path:
- `platform/mt6990/src/core/download.c`, the `USB CDC ACM for preloader` / `MT65xx Preloader` gadget and
  `USB handshake`
- `usbdl_send_da` / `usbdl_jump_da` and `DA Verification Pass/Fail`
- Quectel's `[ql_fd] GPIO79` / `Force download mode`

BootROM download and UART META strings remain. Result: from b11 on, an SP-Flash-Tool-style "preloader DA" download
over USB is no longer offered by the preloader. b17 changed only an A/B log string (`[QL_AB][ballon]` → `[QL_AB]`).
lk shows no functional string changes until b17 (low-power resource-list renames only).

**Certificates** [C]:
- Every cert1/cert2 in every partition of all four images is signed by the same root key (`0d341acf0703…`) and
  the same image key (`e4c6bfdbe196…`).
- All fields are identical across versions, including OID 2.2 (the candidate version field) = 0 everywhere.
- The preloader GFH `FILE_INFO` version is 1 in all four.

## 2. Odido configuration changes

| Step | `rom_convert` / defaults (`zcfg_config.json`, `zcfg_predef.json`) |
|---|---|
| b7→b9 [C] | Route `AXESS_STUN` 62.58.244.22 replaced by `ETH_SPD` 10.204.49.172/29 (+ SP trust domain 10.204.49.172/32, the Odido remote-management host). Second WAN (Ethernet VLAN 300, `IP.Interface.4`) and DHCP option 60 `NR5307` disabled, so the default gateway is cellular only. IP-passthrough remote-mgmt services `IPPT_WAN`→`IPPT_ONLY`. Wi-Fi `ExtensionChannel` Auto→AboveControlChannel. EasyMesh moved under `X_ZYXEL_EXT`. `FactoryResetOnUpgrade` (false) added. Admin pages dropped DNS, IGMP_MLD, MAC_Filter, PPTP_VPN, USB_Service, Vlan_Group, Power_Monitor. 3 password fields gained a complexity rule (lower+upper+digit). Quectel APN database reshuffled. |
| b9→b11 [C] | **ACS username and password added to `rom_convert`** (F-053; values redacted, 15 chars each), and the default `ManagementServer` credentials changed to them. The default hash of the second LogGp[0] (supervisor-level) account changed (length 32→55, so a different format). Admin page list re-gained `DNS` (so DDNS). `GUI Flag1` 17341730→17339682 (bit 11, 0x800, cleared; no consumer known, page 03 §3b) [G for meaning]. |
| b11→b17 [C] | No default-config change. `libzcfg_be` now applies `rom_convert` only when a `/data/firmware_upgrade` flag exists [L]. |

These stayed the same in all four [C]:
- APN `fwainternet`, ACS URL `https://acs.indetel.net:7548/rid={IMSI}`, `EnableCWMP` true, periodic inform 86400 s.
- `X_ZYXEL_CheckCertificate`/`CN` **false**, bound to `Multi_WAN`/`IP.Interface.3`.
- `X_ZYXEL_LifeMoteAgent` empty, `HideAutoOnlineFWUpgradeGUI` false.
- The SP remote-management services (`REMO_SRV` 4/5).

`DownloadScriptTR69` is not in any shipped default (schema/runtime value, F-1502).

## 3. Bands

`lib/vendor_modules/libvdr_mtk_module.so` supported-band strings [C]:

| | LTE | NR |
|---|---|---|
| b7 | B1,B3,B5,B7,**B8,B20,B28**,B32,B38,B40,B41,B42,B43 | n1,n3,n5,n7,**n8,n20,n28**,n38,n40,n41,n75,n76,n77,n78 |
| b9, b11, b17 | B1,B3,B5,B7,B32,B38,B40,B41,B42,B43 | n1,n3,n5,n7,n38,n40,n41,n75,n76,n77,n78 |

The removal happened in **b9**, which matches the forum. No other band list was found:
- `cm`, `libmmm` and `libzywwan` contain none.
- The defaults contain none.
- `MCF_OTA_1.img` carries no band strings.

The modem hardware still supports these bands (F-503). From b11 on, admin cannot use `cellwan_band` because of the
deny list (§4).

## 4. Security-relevant changes

| Item | b7 | b9 | b11 | b17 |
|---|---|---|---|---|
| DDNS sink `beDynamicDnsStart` (F-033) | present [L] | **present [C]**: unquoted fields into `zcfg_system()` **and** `/var/spool/cron/ddns/root` (`old_decomp/b9_libzcfg_be_beDynamicDnsStart.c`) | + `ez-ipupdate` binary, `HideDynamicDNSTab` dropped from zhttpd, admin gets `DNS` page | same |
| DAL privilege gate | no check [L] | **no check at all** in `zcfgFeDalHandler` (`old_decomp/b9_libzcfg_fe_dal_zcfgFeDalHandler.c`) [C] | `authorizeDalHandlerByDenyApiList` / `denyHandlerMedium` added (page 07 §3) [C] | same |
| GUI level source | `localStorage.loginLevel` (16 uses) | 22 uses | Navbar and Wi-Fi pages ask `/cgi-bin/loginAccountLevel` instead (7 localStorage uses left) [C] | same |
| zhttpd catch-all `/cgi-bin/<x>?oid=RDM_OID_*` (F-701) | present [L] | present [L] | present [C] | present [C] |
| Unauth `/DevInfo_Get`, `/deviceInfo.page`, `/getCellularBasicInformation` | present; crash bug `json_object_put(param_1)` (F-1709) **present** [C] (`old_decomp/b7…FUN_0012a3f4`) | present [C] | present | present (FUN_0012a8f0) |
| Session cookie | no `Secure` | no `Secure` | `Secure` added [C] | same |
| atcid 0.0.0.0:17171, QFOTADL/QFOTAUPG (F-1201/F-1901) | same binary as b9 [C] | present [L] | present | present; **new handlers** `AT+QADBCTL` (USB adbd), `QSECBOOT`, `QKENDC`, `ERAT`; writes IMEISV "31" (`AT+EGMR=1,9`) at start [C] |
| ztr69 script download (F-1502) | `/tmp/altiboxscript` | same | renamed `/tmp/script_downloaded`; `zos_formsys` system wrapper added | same |
| zupnp (F-1301) | identical b7=b9 [C] | | rebuilt, no string change | OpenSSL 3 only |
| zcfg socket dir `chmod 777 /var/lib/.sock/` | yes | yes | yes | yes [C] |

**Fixed**
- b9: removed the bundled 2013 Zyxel test certificate *with private key* (`/etc/cert/cserver.org.key`, expired
  2023, used by zhttpd/zhttpd_rest in b7). Self-signed certificate lifetime went from 10 to 30 years.
  `libztr69` gained `isValidCookie/Domain/Path`.
- b11: added the DAL deny list (it locked admin out of `cellwan_psru` passthrough, `cellwan_band`, `cellwan_sms`
  writes, `login_privilege` …), which is the "lockdown" the forum reported.
- b11: server-side login level in the GUI.
- b11: `Secure` cookie.
- b11: length checks in `dhcpc_process_provision` and the ZyEE action handler.
- b11: LAN-side `Service_*` REJECT rules, and ICMPv6 RA/NS filters limited to non-`br+` interfaces.

The lockdown is partial. Admin still reaches every object through the catch-all (F-701/F-908), and `ddns` was never
denied.

**Introduced**
- b11: the `ez-ipupdate` binary and an admin DDNS page. The sink itself is older: b9 already ran it through
  `system()`, so the cron/`;` injection predates b11.
- b11: ACS credentials shared across units, in `rom_convert`.
- b17: new unauthenticated AT handlers on 17171 (`QADBCTL` restarts USB with adbd enabled).
- b17: QCA-style `wlanconfig %s … | grep %s` / `hostapd_cli` strings in the DAL (probably dead code on MT7990)
  [G].

**Removed components**
- b9: A-GPS/SUPL (`mtk_agpsd`, lab/carrier SUPL CAs), `ql_ril_service`/`libqlril`, `lte_srv`, the sample tools.
- b11: Zyxel **`app-agent`**, the One Connect phone-app LAN agent. It has a UDP discovery listener, a TCP command
  server and parental-control/Wi-Fi/FW-upgrade features (`feature.json` AppVersion 2.3). It contains no outbound
  URLs, so it did not phone home [L]. It was started by `esmd` only when `X_ZYXEL_OneConnect.EnableAppagent` is
  true, which is **false** by default [C].

## 5. Downgrade (Q-010)

**Verdict: flashing b7/b9 would very likely be accepted** [L; not tried, by design]. Each check on the way passes:
1. **Image signature**: all four images verify with the device's `pubKey.pem`, with the same model ID `05030007`
   (`<ver>/decrypt.json`, `header.json`) [C].
2. **Linux updater**: no version comparison (F-605) [C].
3. **Boot chain**:
   - Same root and image key in all versions.
   - Every cert version field is 0 in old and new images, so an OTP anti-rollback counter could never have been
     raised [C for the fields, L for the meaning].
   - Secure boot is off in eFuse anyway (F-1802).

Practical caveats [G]:
- The P47→P18 modem firmware and NVRAM compatibility.
- b7 has no schema conversion in `zcmd` (added in b9), so a b17 config may not migrate. Expect a factory reset.
- The ACS still serves b17 and can push it back at the next inform.
- The b7/b9 preloader would bring back the USB DA download path, if the update writes boot0 at all (F-110:
  preloader excluded from A/B sync).

Only **b7** has B8/B20/B28/n8/n20/n28 in the Zyxel list. b9 already lacks them, but it does have the ungated DAL.
Both bring back older modem firmware (P18/P31).
