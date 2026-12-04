# 03 — What Odido customises (vs Zyxel generic), and how the GUI hides things

Firmware V1.00(ACJG.1)NR53_b17D0430. Offline analysis, 4 Dec 2026. Answers **Q-004**. Findings F-301 … F-312.

Labels: **[C]** confirmed in code/config/script, **[L]** likely, **[G]** guess. Secrets (ACS login, Wi-Fi keys,
passwords) are deliberately *described*, never quoted.

Evidence and reproducible scripts: `artifacts/r2_odido/` (`menu_per_group.txt`, `beGuiCust_boot_disasm.txt`,
`zcfg_config_defaults.flat.txt` = flattened defaults with secrets redacted, `scripts/menusim.py`).

---

## 1. Two layers, not one

| Layer | File | What it is |
|---|---|---|
| Factory defaults | `/etc/sysconfig.tar.gz` → `zcfg_config.json` (+ `zcfg_predef.json`) | **Already Odido-tailored** for this ACJG build: `Odido-` SSID prefix, NL country code, Dutch UI, Odido APNs, Odido ACS, management routes. [C] |
| `rom_convert` | `/etc/rom_convert` (9 actions) | Re-applies a handful of Odido values **only on the first boot after a firmware upgrade**, so that configs carried over from older firmware get the new Odido values. [C] |
| GUI build flags | compiled into `zhttpd` / `libzcfg_be.so` / `app.js` | Decide which pages and tabs exist at all. See §3. [C] |

We have no generic (non-Odido) NR5307 image to diff against, so "Odido-specific" below is a judgement per value
(Odido name, Dutch locale, Odido host names), marked as such.

### When rom_convert runs [C]
- `beConfigBoot` (`libzcfg_be.so.c` ~18820) parses `/etc/rom_convert` **only if `/xdata/firmware_upgrade` (or
  `/data/firmware_upgrade`) exists**, then deletes the flag. Otherwise it logs "firmware_upgrade flag not found, rom convert fail."
- That flag is created by `/etc/init.d/1restore` (S00) only when `/data/sysupgrade.tgz` is present, i.e. after a sysupgrade.
- A factory reset therefore does **not** run rom_convert; it does not need to, because the defaults already hold the same values.
- Supported actions: `Set` (merge parameters into an existing instance; skipped if `/xdata/TE_mode` exists), `Add` (with
  `key`: create a new instance only if no instance has the same key value), `Del`, `DelCCWAN`, `DelAdmin`. Odido uses only `Set` and `Add`.

## 2. Every rom_convert action

| # | Action | Object (instance) | Values | Plain meaning | Same as default? |
|---|---|---|---|---|---|
| 1 | Add, key `IPAddress` | `RDM_OID_SP_TRUST_DOMAIN` | Enable, `10.204.49.172` /32 | Allow Odido's management host to reach the router's "service provider" services (HTTPS GUI). | yes (SPTrustDomain.2) |
| 2 | Set | `RDM_OID_MGMT_SRV` [0] | URL `https://acs.indetel.net:7548/rid={IMSI}`, ACS username + password (**plain text, redacted here**) | TR-069 ACS address and login. `{IMSI}` is filled in per unit; the login is the same on every unit (F-053). | yes |
| 3 | Set | `RDM_OID_CELL_ACCESS_POINT` [1] | APN `fwainternet`, `X_ZYXEL_ManualAPN=true` | Internet APN, fixed instead of auto-selected from the APN table. | yes |
| 4 | Set | `RDM_OID_ROUTING_ROUTER_V4_FWD` [1,4] | Alias `ETH_AXESS`, dest `62.58.244.20` mask /29 | Static route to an Odido/partner subnet. In defaults it points at IP.Interface.3 = **Cellular WAN 2 (management APN)**. | yes |
| 5 | Set | `RDM_OID_ROUTING_ROUTER_V4_FWD` [1,5] | Alias `ETH_SPD`, dest `10.204.49.172` mask /29 | Static route to the management host's /29 over the management APN. | yes |
| 6 | Set | `RDM_OID_ZY_LOG_CFG_GP` [1] | `GP_Privilege=http` | Supervisor/root group may log in over the web only. | yes |
| 7 | Set | `RDM_OID_ZY_LOG_CFG_GP` [2] | `GP_Privilege=http` | Admin group may log in over the web only. | yes |
| 8 | Set | `RDM_OID_REMO_SRV` [4] = TELNET | `Enable=true`, `Mode=""` | Telnet service object on, but Mode empty = **not allowed from LAN, WAN or trust domain** (app.js maps LAN/WAN/TrustDm checkboxes to Mode; all off = `""`). | yes |
| 9 | Set | `RDM_OID_REMO_SRV` [5] = SSH | `Enable=true`, `Mode=""` | Same for SSH: closed everywhere. This is why rooting needed F-033. | yes |

Interpretation of ETH_AXESS / ETH_SPD names: [G] "Axess" and "SPD" are probably Odido-side system names (ACS /
service-provider domain); not verified (offline).

## 3. GUI flags — how hiding really works

There are **three** independent mechanisms. Only one of them uses `X_ZYXEL_GUI_CUSTOMIZATION.Flag1`.

### 3a. `/getWebGuiFlag` = compile-time constants [C]
`zhttpd` handler FUN_0012e60c (`zhttpd.c` ~12987–13260) builds the JSON that `app.js` stores as `$store.state.guiFlag`.
Almost every value is a **hard-coded constant** (Zyxel build options), *not* read from Flag1/Flag2. Only
`BlockSpecialChar/AllowFilter/BlockChar/AllowCharList/ShowQuickStartSIMStatus/HideAutoOnlineFWUpgradeGUI`, `InputCheckList`,
`showLAN5` (port present) and `isIpPassThruEnabled` (IP-passthrough object active) come from the config. Notable values:

| Flag (value) | Effect in app.js |
|---|---|
| `taaaeCustomization` (true) | The main operator lock. For any login level other than `high`: Broadband page loses Broad, WwanBackup, EthWanLan, CellWanApn, CellWanMultiApn, **CellWanBand**, CellWanPlmn, **CellWanPassthru**, **CellWanSms** (only the SIM tab remains); Wireless loses Guest, MACAuth, WMM; Firewall keeps only its first tab; DNS loses the Entry tab (DDNS stays); Remote MGMT loses the pass-through tabs and hides HTTP/FTP/TELNET/SSH rows; LAN loses CustomDHCP. Also selects the `livelyPurple` theme. [C] |
| `showScheduleReboot` (false) | Scheduled-reboot tab removed for everyone. [C] |
| `_80211beShow` (false), `SupportMLO` (not sent → false) | Wi-Fi 7 / MLO UI hidden. [C] |
| `HideAutoOnlineUpgrade` (true) | Auto online firmware upgrade UI hidden. [C] |
| `ABPY_GUI_Customization` (true) | User Account page: no "add account" button once accounts exist, no delete icons. [C] |
| `ABJG_GUI_Customization` (true) | Steering-status table format only. [C] |
| `hideCCWan`, `HideInterfaceGroup`, `hideVlanGroup`, `hideIGMP_MLD`, `hideDSL`, `hideALGTab`, `hidePortTriggeringTab`, `HidePolicyRouteTab`, `HideMediaServerTab`, `hide802_1x`, `hideWakeOnLan` (true) | Generic feature hides. [C] |
| `supportSms`, `supportSmsCmd`, `supportMultiAPN`, `showZyEE`, `support5GNSA`, `ShowWiFiGuest` (true) | Features exist (visible to supervisor; several tabs then removed for admin by taaae). [C] |
| `show_WPS_tab` (false), `show_web_help` (false), `showMeshLabel` (false) | Hidden. [C] |

The customer tags (`taaae`, `ABJG`, `ABPY`) are Zyxel project codes reused for this build; which project each one
originally belonged to is unknown [G].

### 3b. Flag1 bits [C for code, L for the runtime value]
- Stored default: `Flag1 = 17339682 = 0x01089522` (bits 1,5,8,10,12,15,19,24).
- **Every boot**, the `beGuiCust` boot handler (`libzcfg_be.so` vaddr 0x5a858, disassembly in
  `artifacts/r2_odido/beGuiCust_boot_disasm.txt`) rewrites it: `Flag1 = (Flag1 & 0xFDFFFEFF) | 0x10186003`.
  This is how Zyxel build options are folded into Flag1. Runtime value therefore **`0x1118F423`** (bits
  0,1,5,10,12,13,14,15,19,20,24,28). Not yet read back on the device [L].
- Bits that code actually tests (all decompiled binaries plus `libzcfg_fe_tr98.so`):

| Bit | Mask | Tested in | Meaning | Odido runtime |
|---|---|---|---|---|
| 0 | 0x1 | zhttpd menu filter, portMirror page, zcmd/tr98 map, `beDeviceSummaryUpdate` | **Hide VoIP**: removes `voip` menu and `VoIP_Status`, voice.log download, voice objects from TR-098 map and DeviceSummary | **set** (forced at boot) |
| 2 | 0x4 | DAL `zcfgFeDalEthWanLan` | Set = "device does not support LAN4→WAN" | clear → Ethernet-WAN switch supported |
| 7 | 0x80 | zhttpd menu filter | Hide `TR-069_Client` and `TR-064` menus | clear |
| 10 | 0x400 | zhttpd menu filter | Hide `TR-064` | set (no such menu item anyway) |
| 17 | 0x20000 | zhttpd `/init`, login | Single-login mode ("Duplicated login") | clear → several sessions allowed |
| 24 | 0x1000000 | zhttpd menu filter | Hide `xDSL_Statistics` | set |

  Bits 1, 5, 12, 13, 14, 15, 19, 20, 28 are set but **no code in the analysed binaries tests them** (dead/other-model
  options) [L]. Bit 8 and 25 are force-cleared at boot. Flag2/Flag3 exist in the schema but are absent from the
  defaults and unused by the code we have.

### 3c. Server-side menu filtering of `menu.json` [C]
When the browser fetches `/web/static/json/menu.json`, zhttpd (code at 0x2cb00–0x2cd20) filters it:
1. **For everyone**: FUN_0012c05c removes the Flag1-gated items above plus a hard-coded list: `IGMP_MLD, Vlan_Group,
   Interface_Grouping` (unless HideCCWan), `USB_Service, Tunnel_Setting, Parental_Control, PPTP_VPN, IPsec_VPN, EoGRE,
   McastSt, WWAN_Statistics, GPON_Status, VPN_Status, TR369_LocalAgent, Email_Notify, Sms_Notify, Proximity_Sensor,
   Power_Management, Home_Connectivity, Gpon, Slid, Azimuth`; and `Home_Security, Parental_Controlcs` if a licence flag
   (object 0x22e18) is set.
2. It finds the logged-in account, takes its **login group's** `Page` and `HiddenPage` (only if `GP_Privilege` contains `http`).
3. Level `high`: only `HiddenPage` items are removed. Other levels: keep only items listed in `Page`
   (empty `Page` = drop all menus), then remove `HiddenPage` items.
4. Odido's defaults define **no `HiddenPage` at all**; restriction is done purely with `Page` allow-lists.

Caveat [G]: the filter deletes array items while iterating with a cached length; neighbours of a deleted item could
escape the filter. Check by fetching `menu.json` as admin on the device.

## 4. Visible pages per login group

Result of `scripts/menusim.py` (menu.json + defaults + runtime Flag1) — [L] until checked on the device.

| Menu | supervisor / root (`high`) | admin (`medium`) | low (no accounts) |
|---|---|---|---|
| Network | Broadband, Wireless, Home_Networking, Routing, NAT, DNS | Broadband*, Wireless*, Home_Networking*, NAT, DNS* | — |
| Security | Firewall, MAC_Filter, Home_Security†, Parental_Controlcs†, Scheduler_Rule, Certificates | Firewall* (first tab only) | — |
| VoIP | removed | removed | — |
| System monitor | Log, Traffic_Status, ARP_Table, Routing_Table, WLAN_Table, Steering_Status, CellWan_Status | same | Log, Traffic_Status, ARP_Table, Routing_Table, CellWan_Status |
| Maintenance | System, User_Account, Remote_MGMT, SP_Domain, TR-069_Client, ZyEE, Power_Monitor, SNMP, Time, Log_Setting, Firmware_Upgrade, Backup_Restore, Reboot, Diagnostic_id | User_Account, Remote_MGMT*, Log_Setting, Backup_Restore, Reboot, Diagnostic_id | User_Account, Remote_MGMT, Log_Setting, Backup_Restore, Reboot, Diagnostic_id |

`*` further trimmed by `taaaeCustomization` tabs (§3a). `†` unless the licence flag hides them.
**Hidden from admin but shown to supervisor**: Routing, MAC_Filter, Scheduler_Rule, Certificates, Home_Security,
Parental_Controlcs, System, SP_Domain, TR-069_Client, ZyEE, Power_Monitor, SNMP, Time, **Firmware_Upgrade**.
Admin's `Page` list also names `Parental_Control` and `Email_Notify`, but step 1 removes them for everyone, so they never show.

Group facts from defaults [C]: group 1 = `high` (two accounts: root-type with privilege `login`, supervisor with
`login,httpd,samba`, lockout 3 tries / 900 s); group 2 = `medium` admin (`DefPwLength` 10, idle 300 s, lockout 3 tries
/ 300 s, change-default-password page with a Skip button); group 3 = `low`, no accounts. Web session timeout 900 s.

Hiding is UI-only: the DAL privilege check is per page tag, and e.g. `cellwan_band`, `cellwan_psru` (IP passthrough),
`cellwan_plmn`, `cellwan_mapn`, `ethwanlan` are tagged `Broadband`, which admin has; `schedule_reboot`,
`mgmt_srv_passthru`, `trust_domain_passthru` are tagged `Remote_MGMT` (admin has it) [L, per F-032 + `daltable.txt`].

## 5. Notable defaults (what is Odido, what is generic)

| Area | Default | Odido-specific? |
|---|---|---|
| Wi-Fi SSID | empty SSID, `X_ZYXEL_SSIDPrefix="Odido-"`, suffix 6 chars, `SSIDType=MAC` → `Odido-XXXXXX` from MAC; key from MRD (F-021) | yes [C] |
| Wi-Fi radios | 2.4 GHz `b,g,n,ax` 40 MHz, auto-channel only 1/6/11; 5 GHz `a,n,ac,ax` **160 MHz**, skips ch 116–128; country `NL/3`; OneSSID on; WPA3-Personal-Transition, AES; WPS on (PBC only); no 6 GHz radio and no `be` standard in the data model (see page 08) | NL yes; rest likely generic |
| EasyMesh | enabled, controller role | generic [L] |
| Cellular | APN1 `fwainternet` (Cellular WAN 1, IPv4, no auth, manual); **APN2 `fwamanagement01.indetel.net`** (Cellular WAN 2, IPv4) — a second PDN dedicated to management; `PreferredAccessTechnology=Auto`; no band lock in defaults | yes [C] |
| Routing | default routes via WAN1, WAN2 and ETHWAN; static routes ETH_AXESS / ETH_SPD via the management APN | yes [C] |
| TR-069 | CWMP on, ACS above, periodic inform 86400 s, conn-request port 7547 (UDP 7678), bound to `Multi_WAN`, STUN off, **certificate check off** (F-054), data model `TR-098` | yes [C] |
| Remote management | LAN: HTTP/HTTPS/PING `LAN_ONLY`; FTP/TELNET/SSH `Mode=""` (closed). Service-provider side: only **HTTPS** enabled, trust domains `10.1.3.0/24` [G: generic Zyxel] and `10.204.49.172/32` [Odido]. IP-passthrough variants on ports 2008x/2002x, `IPPT_ONLY` | mixed |
| Firewall | enabled, "UserDefined" level based on `Low`, default policy Drop, DoS protection on, ping not blocked, IPv6 firewall off | generic [L] |
| IPv6 | `IP.IPv6Enable=false`, PDP type IPv4 | yes/likely [L] |
| DNS | DHCP hands out router as "DNS Proxy"; upstream = ISP | generic |
| NTP / time | `pool.ntp.org`, `clock.nyc.he.net`, `clock.sjc.he.net`; TZ CET/CEST Amsterdam | servers generic, TZ Odido |
| UI | languages `en,nl`, default `nl`; theme `livelyPurple` | yes [C] |
| Leftovers | `X_ZYXEL_System_Info.Location="Taiwan"`, landing page `www.zyxel.com` (off), FOTA `UserAgent="updateforA1"`, OneConnect customer `ZYXEL`, REST server port 20443 | generic Zyxel [C] |
| FOTA | periodic at 01:00 + random ≤7200 s, `ForceUpgrade=true` (see F-050/F-051) | — |
| LifeMote | agent code present (`Downloadlifemote.sh`, `beLifemote`), but runs at boot only if its object has Enable + URL; **no LifeMote values in the defaults**, so it is off until set (e.g. by the ACS) | [C] code, [L] state |
| Other | UPnP on; SIP ALG on; parental control off; QoS off; WWAN backup off; USB host enabled; SMS stored in `/xdata/SMS`, forwarding off | generic |

## 6. Present in firmware but hidden or off for Odido

| Feature | Exists? | How it is hidden / disabled | Who can still use it |
|---|---|---|---|
| IP passthrough ("bridge") | yes: `cellwan_psru` DAL, `CellWanPassthru` tab, IPPT remote-mgmt services | taaae removes the tab for non-`high` | supervisor GUI; admin via DAL [L] |
| Band selection / lock | yes: `cellwan_band` DAL, `CellWanBand` tab | taaae, non-`high` | supervisor GUI; admin via DAL [L]; band list itself limited by F-042 |
| PLMN / network selection | yes: `CellWanPlmn` | taaae, non-`high` | supervisor |
| APN / multi-APN edit | yes | taaae, non-`high` | supervisor |
| SMS inbox / SMS commands | yes: `supportSms`, `supportSmsCmd`, `CellWanSms` | taaae, non-`high`; `Sms_Notify` menu removed for all | supervisor |
| Ethernet WAN (LAN4→WAN) | yes, Flag1 bit 2 clear | `EthWanLan` tab removed for non-`high` | supervisor |
| Scheduled reboot | yes: `schedule_reboot` DAL | `showScheduleReboot=false` (all levels) | API only [L] |
| Wi-Fi 7 / MLO, 6 GHz | code paths in app.js; MT7990 driver | `_80211beShow=false`, `SupportMLO` absent, no be/6 GHz in data model | nobody via GUI (page 08) |
| VoIP | full voice data model + DAL `VOIP_Status` | Flag1 bit 0 forced at boot | nobody |
| USB service (Samba/DLNA/print) | yes | `USB_Service` menu removed for all | nobody via GUI |
| Parental control / content filter / F-Secure | DAL present | `Parental_Control` removed for all; `Parental_Controlcs` licence-gated | supervisor maybe |
| VPN (PPTP, IPsec), EoGRE, tunnels | menus present | removed for all | — |
| Email notification | yes | removed for all | — |
| Firmware upgrade page, Time, TR-069 client, SNMP, ZyEE, certificates, static routing | yes | not in admin's `Page` list | supervisor |
| Guest Wi-Fi, MAC auth, WMM | yes | taaae, non-`high` | supervisor |
| Telnet / SSH / FTP | services exist | `Mode=""` (rom_convert + defaults), rows hidden in GUI | nobody without root |

## Open points
- Read `Flag1` from the live `/xdata/zcfg_config.json` to confirm `0x1118F423` (read-only command).
- Fetch `menu.json` as admin to confirm §4 and the iteration caveat.
- Identify what Flag1 bits 1, 5, 12–15, 19, 20, 28 meant in other Zyxel products (no consumer in this firmware).
