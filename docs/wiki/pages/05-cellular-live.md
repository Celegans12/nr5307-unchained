# 05 — Cellular, measured live

Answers **Q-006** ("what can the modem hardware do vs what Zyxel allows"). Measured on the owner's unit on
2026-12-04 (uptime ~40 min, connection in use), read-only, over SSH as root. Confidence labels as in the README.
Identifiers (IMEI, IMSI, ICCID, cell IDs, TAC, NR-ARFCN, IP addresses) were masked at the source or left out.

## How the commands were sent

- `mipc_wan_cli --at_cmd '<AT>'` — the same path Zyxel's own scripts use (`/etc/init.d/ql_set_modem`,
  `disable_ims.sh`, `libvdr_mtk_module.so`). It goes over MIPC to the modem while `cm` keeps running; the data
  session stayed `CM_CONNECTED` throughout (checked in `cm.log` before and after).
- Only read (`?`), test (`=?`) and info commands were sent, one at a time, about a second apart:
  `ATI`, `AT+CGMR`, `AT%XSMDVER?`, `AT+EPBSEH?`, `AT+EPBSEH=?`, `AT+ECAINFO?`, `AT+ERAT?`, `AT+ECASW?`,
  `AT+ESMLCK?`, `AT%SAPLMN?`, `AT%SAPLMN=?`, `AT+EIMSCFG?`, `AT+EIMSCFG=?`, `AT+COPS?`, `AT+CEREG?`,
  `AT+C5GREG?`, `AT+EGREG?`, `AT+ECBDINFO?`, `AT+ECSQ`, `AT+EDMFAPP=6,4`, `AT+EDMFAPP=6,10`, `AT+CGDCONT?`;
  plus `mipc_wan_cli --nw_get_rat / --nw_get_signal / --show_register_status` and `cmctl get moduleInfo`
  (`get` only reads `cm`'s shared memory; checked from the `cmctl` usage/strings).

## 1. Module and firmware

| Query | Result |
|---|---|
| `ATI` | `Quectel / RG620T-EU / Revision: QuectelT830R03A01` |
| `AT+CGMR` | `MOLY.NR16.R2.MD800.MP.V25.2.P47, 2024/07/09 11:37` |
| `cmctl get moduleInfo` | firmware `QuectelT830R03A01_xx.001.xx.001`, model name `MTK2` |
| `AT%XSMDVER?` | `+CME ERROR: 4` (not supported) |

**Confirmed.** The running modem firmware is **P47** (July 2024), not P29 as F-040 records from the dump strings —
F-040 should be corrected (P29 is probably an older string left in the image, or a different component).
The EU variant (`RG620T-EU`) is fitted; `ql_set_modem` sends `AT+EINFO=32` at boot for that variant.

## 2. Band masks: current vs hardware capability

Raw (current, `AT+EPBSEH?`):

```
+EPBSEH: "00000080","00000091","80000055000007A0","00000055000001A000003C00","00000055000001A000003400"
```

Raw (capability, `AT+EPBSEH=?`):

```
+EPBSEH: "00000080","00000091","880800D5000027A0","080800D5000001A000003C00"
```

Fields: GSM, UMTS, LTE, NR (SA), and in the `?` form a fifth NR-NSA mask.

### Decoding (MediaTek convention)

Each mask is a hex string made of 32-bit words, **least-significant word first**; inside a word, **bit k = band
32·w + k + 1** (bit 0 of word 0 = band 1). Worked example for the current LTE mask `80000055 000007A0`:

- word 0 `0x80000055` = bits 0,2,4,6,31 → **B1, B3, B5, B7, B32**
- word 1 `0x000007A0` = bits 5,7,8,9,10 → bands 38,40,41,42,43 → **B38, B40, B41, B42, B43**

That is exactly Zyxel's hard-coded LTE list (F-042), which validates the bit order (a big-endian reading would
give nonsense like B57-B63). NR uses the same rule with three words (bands 1–96). Zyxel's write format in
`libvdr_mtk_module.so` (`AT+EPBSEH=,,"%08x%08x%08x","%08x%08x%08x%08x"`) uses the same layout, padded with an
extra word.

| Mask | Current (what Zyxel set) | Hardware capability | Extra in hardware |
|---|---|---|---|
| LTE | B1, B3, B5, B7, B32, B38, B40, B41, B42, B43 | B1, B3, B5, B7, **B8**, **B20**, **B28**, B32, B38, B40, B41, B42, B43, **B46** | B8, B20, B28, B46 (LAA) |
| NR SA | n1, n3, n5, n7, n38, n40, n41, n75, n76, n77, n78 | n1, n3, n5, n7, **n8**, **n20**, **n28**, n38, n40, n41, n75, n76, n77, n78 | n8, n20, n28 |
| NR NSA | n1, n3, n5, n7, n38, n40, n41, n75, n77, n78 | — (not reported separately) | — |
| GSM / UMTS | `0x80` / `0x91` (same in both) | same | — |

Cross-check: the bands in use right now (B3, B7, n78, n1 — section 4) are all inside the current mask. **Confirmed.**
GSM/UMTS decoding is a **guess** (UMTS `0x91` = bits 0,4,7 → B1/B5/B8 under the same rule); they are irrelevant
because the RAT mode excludes 2G/3G.

**Conclusion (confirmed):** the modem hardware/firmware supports B8, B20, B28, n8, n20 and n28; they are absent
only because Zyxel's vendor module writes a mask without them. The low bands matter in the Netherlands (Odido
uses B20/B28/n28 for coverage), so a hand-written mask including them is accepted by the modem (consistent with
F-043). Nothing was written during this session.

## 3. RAT mode, SIM lock, SA whitelist, IMS

| Query | Result | Reading |
|---|---|---|
| `AT+ERAT?` | `13,0,19,0,0` | mode **19 = LTE+NR** (confirmed by `--nw_get_rat`: "Current: 4/5G"); current RAT 13 = EN-DC |
| `AT+ECASW?` | `1` | carrier aggregation enabled |
| `AT+ESMLCK?` | 7 categories, each `(cat,2,5,0,0,n,0)`, then the current SIM's IMSI (not copied) and trailer | all categories state 2 with **0 lock codes set** → no modem SIM lock (likely; state 2 = disabled per MediaTek SML layout) |
| `AT%SAPLMN?` / `=?` | `+CME ERROR: 4` | command **not supported** by this modem firmware |
| `AT%XSMDVER?` | `+CME ERROR: 4` | same; Zyxel's code reads this to decide whether the whitelist exists ("Please update modem codes to support enable/disable plmn white list") |
| `AT+EIMSCFG?` | bare `OK`, no values | inconclusive; `=?` shows the 6-field format `(0,1,3),(0,1,3),(0,1),(0,1),(0,1),(0,1)` |

Note: `AT+ESMLCK?` output includes the IMSI — anyone logging this command's output leaks it.

**SA whitelist (likely):** the `AT%SAPLMN` path in `libvdr_mtk_module.so` is dead on this modem firmware, so SA is
not being blocked by a PLMN whitelist. The device is not on SA (`AT+C5GREG?` → `0,0`, not registered) while the SA
mask is populated; why it stays NSA is open (network/SIM provisioning is the **guess**).

## 4. Registration and carrier aggregation (no identifiers)

- `AT+COPS?` → automatic selection, PLMN 20416 (Odido NL, public code), AcT **13 = E-UTRA–NR dual connectivity**.
- `AT+CEREG?` → `0,1` registered, home; `AT+C5GREG?` → `0,0` (no SA). `--show_register_status`: home.
- `AT+EDMFAPP=6,4` (cell table; IDs masked): 

| Carrier | Band | Channel | Bandwidth index |
|---|---|---|---|
| LTE PCC | B3 | EARFCN 1800 | 5 (20 MHz) |
| LTE SCC 1 | B7 | EARFCN 3300 | 5 (20 MHz) |
| LTE SCC 2 | B3 | EARFCN 1656 | 3 (10 MHz) |
| NR PCC | n78 | (masked) | — |
| NR SCC | n1 | (masked) | — |

So the live combo is **LTE 3CC (B3+B7+B3) anchor + EN-DC n78 + n1** (confirmed from EDMFAPP; bandwidth-index
mapping is likely). `AT+ECAINFO?` → `3,200,200,100,0,0` (first field 3 = LTE CC count, likely; rest unknown).
`AT+ECBDINFO?` → `128,78,,,,,` (NR band 78, likely).
- `AT+ECSQ`: LTE line RSRP −307/4 = **−76.8 dBm**, RSRQ −12 dB, band 3; NR line RSRP −273/4 = **−68.3 dBm**, RSRQ
  −11 dB, band 78 (quarter-dB fields, likely). `--nw_get_signal` independently reports NR RSRP −69 dBm.
- `AT+CGDCONT?` → one context, `IP`, APN `fwainternet` (matches the Odido manual APN in 00-overview §6).

## 5. cm.log check (F-047)

In this boot's `/var/log/cm.log` (≈12k lines, INFO level): no AT traffic is logged; every few seconds `cm` dumps the
full `apnInfo` block, including the public IPv4 address, gateway, DNS and an `authPassword` field (empty here —
no APN auth). The single SIM line has an empty IMSI and `pinCode.len:0` (no PIN set on this SIM). So F-047 holds as
a format risk, but nothing secret is in the current log. The public IP is logged in clear.

## Band test (round 4, 4 Dec 2026)
Method: `ztr69cli set Device.Cellular.Interface.1.X_ZYXEL_PreferredBands=B1,B3,B7,B8,B20,B28,B32,B38,B40,B41,B42,B43,n1,n3,n7,n8,n20,n28,n38,n40,n41,n75,n76,n77,n78`
(B5/n5 left out per tikketak's experience). Modem mask afterwards (AT+EPBSEH?, decoded with F-502):
LTE B1,B3,B7,B8,B20,B28,B32,B38,B40,B41,B42,B43; NR n1,n3,n7,n8,n20,n28,n38,n40,n41,n75–n78.

| | Auto | With low bands |
|---|---|---|
| Down (avg, 8×50 MB Cloudflare over laptop Wi-Fi) | 362 Mbps | 393 Mbps |
| Up (avg, 4×25 MB) | 99 Mbps | 105 Mbps |
| Anchor | B3 | B7 |
| Combo | 3 LTE CC + n78 + n1 | same |

No low band was used; difference is within normal variation (F-1003). Raw data: `artifacts/r4_bands/results.tsv`.
Undo: `ztr69cli set Device.Cellular.Interface.1.X_ZYXEL_PreferredBands=Auto`.
