# Zyxel NR5307 (Odido Klik&Klaar): how the firmware works

Firmware V1.00(ACJG.1)NR53_b17D0430, analysed 4 Dec 2026 from the unit's own filesystem.

Method: the root filesystem was copied from the running modem (`firmware_fs\`) and nine core binaries were
decompiled with Ghidra 12.2 (`decompiled\*.c`, about 3,800 functions). Everything else was read from scripts, JSON
and strings. **[C]** = confirmed in a script, config or decompiled code. **[I]** = inferred from strings only.
Passwords, hashes and keys found in the firmware are deliberately not copied into this file.

---

## 1. The big picture

```
 Browser / app            Odido ACS (TR-069)         Zyxel FOTA server
      |                          |                          |
  zhttpd (443)  zhttpd_rest(20443)   ztr69            periodic_FOTA
      \              |              /                      |
       \   libzcfg_fe_dal.so (105 "oid" handlers)          |
        \            |                                     |
         +--> zcfg message bus (Unix sockets, one ID per process)
                      |
                    zcmd  (owns the configuration, /xdata/zcfg_config.json)
                      |
               libzcfg_be.so (~2,100 functions: turns settings into real actions:
                      |       iptables, dnsmasq, dropbear, Wi-Fi, cron, accounts, firmware upgrade)
          +-----------+-------------+
          |                         |
   cmctl -> cm (connection manager)   OpenWrt services (network, firewall, dropbear, cron...)
          |
   libvdr_mtk_module.so -> MIPC / AT commands -> MediaTek T830 modem (Quectel RG620T module)
```

- Base: **OpenWrt 21.02.7**, MediaTek reference platform `evb6990_cpe_mt7990_emmc`, Linux 5.4, aarch64. [C]
- Storage: 3.8 GB eMMC, 43 partitions, **A/B slots** (two copies of kernel, rootfs, modem firmware). Root is a
  read-only squashfs protected by dm-verity. Only `/data` (`/xdata`, `/xnvfile`, `/xlog`) persists; `/etc` is rebuilt
  from ROM in RAM on every boot. [C]
- Everything Zyxel-specific goes through one config daemon, **zcmd**, and a data model based on TR-181 (the same
  model the ISP's TR-069 server uses). The web page, the REST API, TR-069 and the CLI tools are all just clients. [C]

## 2. Boot

1. OpenWrt `rcS` runs `/etc/rc.d` S-scripts: mount eMMC partitions and pick the A/B slot (`0mount_all`), MediaTek modem
   bring-up (CCCI), Quectel modem tweaks, stock OpenWrt services. [C]
2. `S59zyee-init.sh` loads ZyEE containers (LXC) — this is where our SSH-key startup hook lives. [C]
3. `S99zz_rc3init` starts the Zyxel layer from `/etc/rc3.d`: multiboot listener, firmware public key, certificates,
   cron, syslog, dnsmasq, **zcmd**, Wi-Fi daemon, button handler. [C]
4. `S99zmtk_boot_done` marks the slot as good and then **copies the running slot over the other one**. So after a
   successful boot there is no older firmware left to fall back to. [C]
5. 90 s later `post.sh` self-tests modem, Wi-Fi, Ethernet and zcmd and sets the LED green/red. If zcmd is dead it
   enters a debug mode with a factory root login on 192.192.192.4. [C]

## 3. Configuration (zcmd / zcfg)

- **Factory defaults**: `/etc/sysconfig.tar.gz` (`zcfg_config.json` + level attributes). [C]
- **Odido layer**: `/etc/rom_convert`, a list of set/add actions applied only on the first boot after a firmware upgrade (the shipped defaults already hold the same Odido values; see page 03): TR-069
  server `acs.indetel.net:7548`, APN `fwainternet` (manual), management routes, login-group privileges, remote
  management services. Odido branding is pure data; the code has no Odido-specific logic. [C]
- **Live config**: `/xdata/zcfg_config.json` (+ `.bak`). Optional custom default "ROM-D" in `/xnvfile/romd`. [C]
- **Encryption**: stored passwords (`_encrypt_` prefix), ROM-D and config backups use AES-256-CBC with a key from
  `libzyenckey.so`. The shipped defaults already contain encrypted values, so at least that key is the same on every
  unit [I, strong]. Backups are additionally filtered by login level. [C]
- **Factory reset** (button or menu): deletes `/xdata/zcfg_*` and rebuilds from ROM-D or the (already Odido-tailored) defaults; `rom_convert` runs only after a firmware upgrade (page 03).
  Per-unit secrets (admin password, Wi-Fi key, serial) come back from the manufacturing record (MRD). [C]
  **A reset therefore undoes our settings changes and stops the SSH startup hook (see point 4 in section 8 and the
  BASELINE file for the full undo).** [I]

## 4. Accounts and login levels

| Group | Level | Accounts | Shell |
|---|---|---|---|
| high | supervisor | `supervisor`, `root` | `/bin/sh` |
| medium | administrator | `admin` (password from the sticker / MRD) | `zysh` (restricted CLI) |
| low | user | none | — |

- GUI accounts are turned into real Linux users with `chpasswd`. [C]
- The `supervisor` password appears to be derived from the serial number ("run new supervisor pwd algorithm",
  "ZYXEL@SerialNumber") [I]. Its hash sits in `/etc/passwd`, readable by any process. [C]
- The web UI asks `/cgi-bin/loginAccountLevel` and hides menus by level; per-group `Page`/`HiddenPage` lists in the
  config decide which pages (and therefore which API calls) each level may use. [C]

## 5. Web interface and API

- `zhttpd` serves the GUI on 80/443 with a self-signed certificate generated on first boot; every `/cgi-bin/...`
  handler is built into zhttpd (about 85 paths). `zhttpd_rest` serves a TR-181 REST API on port **20443**. [C]
- The important endpoint is **`/cgi-bin/DAL?oid=<name>`**: 105 named handlers in `libzcfg_fe_dal.so` (ddns, wlan,
  lan, nat, firewall, cellwan_band, user_account, …). GET reads, PUT/POST/DELETE change; changes need the numeric
  `sessionkey` the GUI keeps in `localStorage.zySessionKey`. [C]
- Menus hidden by Odido are hidden **only in the browser** (GUI flags such as `HideDynamicDNSTab`); the API behind
  them still works. That is why the "loginLevel=high" and console tricks from Tweakers worked. [C]
- Logins: password sent base64 (AES/RSA-wrapped over plain HTTP); lockout after 3 tries for 5 min — but the second
  login path `/UserLoginCheck` has no lockout (F-703). [C]
- Round 2 found that any logged-in admin can read/write any data-model object through a catch-all handler (F-701),
  and that some pages leak IMEI/serial/MAC without login (F-702). Details: page 07. [C]

### Why the root trick works (DDNS command injection) [C]
`beDynamicDnsStart` in `libzcfg_be.so` builds a command line by pasting the DDNS fields unquoted after
`/usr/sbin/ez-ipupdate -S … -U <UpdateURL> -h <HostName> …` and writes it into `/var/spool/cron/ddns/root`, which
BusyBox `crond` runs through `/bin/sh` as root. A newline in UpdateURL starts a new cron line of our choosing. zhttpd
does no server-side special-character filtering at all; the blocked-character list is only enforced in the browser
(F-704). Other places that look similarly unsafe (not tested): user-account password (`chpasswd`), SMS send, ping/
iperf/traceroute diagnostics, SNMP community, syslog server, ZyEE container names. [I]

## 6. Cellular side

- Settings flow: data model → `cmctl send <Command>` → **`cm`** connection-manager daemon (state machine, logs
  `/var/log/cm.log`) → MediaTek vendor module → MIPC messages / AT commands → modem. [C]
- Modem: Quectel **RG620T** module with MediaTek T830, modem firmware `MOLY.NR16.R2.MD800…` (sub-6 GHz only). [C]
- **Why B8/B20/n28 are missing**: the supported-band list is a fixed string inside Zyxel's vendor module
  (`B1,B3,B5,B7,B32,B38,B40,B41,B42,B43` / `n1,n3,n5,n7,n38,n40,n41,n75,n76,n77,n78`). It is **not** an Odido
  setting and not a modem limitation (the modem was not asked). Band locks are sent as `AT+EPBSEH=…` bitmasks, so
  setting a preferred list that includes B8/B20/B28/n28 by hand (as tikketak did) reaches the modem. [C]
- **Hidden features**: cell (PCI) lock exists in code (`cmctl send Pcilock`) but not in the GUI; 5G standalone is
  gated by a PLMN whitelist (`AT%SAPLMN`). [C]
- **APN** `fwainternet` comes from Odido's `rom_convert` (manual APN) plus a 1,035-entry default APN table. No
  user-space SIM/PLMN lock exists; a modem-level SIM lock can be read with `AT+ESMLCK?`. [C]
- **IMS is switched off at boot** (`disable_ims.sh`, `AT+EIMSCFG=0,...`). [C]
- **No daily reconnect timer exists in the firmware** — the ~24 h IP change comes from Odido's network. [C]
- Signal values on the status page come from a timer in `cm` using `AT+EDMFAPP`, `AT+ECAINFO?` etc. [C]
- Useful commands (as root): `mipc_wan_cli --at_cmd 'AT+ECAINFO?'`, `mipc_wan_cli --nw_get_signal`,
  `cmctl get moduleInfo`, `AT+EPBSEH?` (current band mask — read before writing anything). [C]

## 7. Updates and remote management

| Path | How it works | State after our changes |
|---|---|---|
| Nightly FOTA | cron `0 1 * * * periodic_FOTA <random delay>` → `secfota.zyxel.com/5g/` → signed AWS S3 link → install | **off** (`PeriodicCheckEnable=0`, cron line gone) [C] |
| FOTA on connection start | `beWanConnectionReady` runs `periodic_FOTA` if the Online-FW-Upgrade flag is on | **off** (flag was already 0) [C] |
| TR-069 (Odido) | `ztr69` → `acs.indetel.net:7548`, can push firmware, change any setting, reboot, factory-reset, install containers, enable the Lifemote agent | **off** (`EnableCWMP=0`, management APN off) [C] |
| Web "check for firmware" | zhttpd contacts secfota.zyxel.com | only if you click it |
| zyMultiboot | at boot listens on the **LAN cable** (multicast) for a firmware/config image | physical access only |
| Factory reset / rom_convert | turns TR-069, management APN and FOTA back **on** | happens only if you reset |

### Firmware image checks [C, from decompiled `zcmdReqFirmwareUpgrade`]
Zyxel header (magic, checksums, model ID) → **only if header flag at offset 0x84 = 1**: RSA-4096 signature check
(`openssl dgst -sha512 -verify /data/pubKey.pem`) and AES decryption → strip header → OpenWrt `sysupgrade` to the
inactive slot → switch slot. With the flag at 0 the image is installed without a signature check ("The fw is not
encrypted, continue to normal upgrading"). OpenWrt's own signature tool (`ucert`) is missing, so that check passes too.
Linux has no anti-rollback (`zyxelCheckFwVer` is a stub, F-605); whether the bootloader blocks old images is open (F-111). Note that TR-069 and the FOTA/Lifemote
downloads do not verify TLS certificates. [C]

## 8. Things worth knowing

1. Odido's TR-069 login is stored in plain text in the firmware and is the same for every unit on this firmware.
2. Firmware signature checking can be skipped by the image itself (flag in its header). Good for custom firmware,
   bad for security — another reason to keep the web interface LAN-only, which it is.
3. After every good boot the other A/B slot is overwritten, so a bad update cannot be rolled back automatically
   once it has booted. Keep the flash dump (`flash_dump_20261204\`).
4. A factory reset re-enables Odido management. Whether our startup hook survives depends on the reset path: the
   normal reset deletes `/xdata/zcfg_*` (hook files stay, but the container entry in the config is gone, so the hook
   stops running); the fallback path `rm /xdata/*` also deletes `startup.sh`. Either way SSH access ends [I].
5. `cm` writes the SIM PIN and APN password in plain text to `/var/log/cm.log` (RAM). [C]
6. The modem has a USB gadget with ADB and an AT port, only enabled by a manufacturing flag. [C]

## Files

- `firmware_fs\rootfs\` — extracted root filesystem; `firmware_fs\runtime\` — runtime `/etc`
- `decompiled\` — Ghidra C output: zcmd, zhttpd, periodic_FOTA, zyMultiboot, libzcfg_fe_dal, libzcfg_be,
  libzyenckey, libzyflash, libzyutil
- `flash_dump_20261204\` — verified full eMMC image
- `BASELINE_before_root.md` — every change we made and how to undo it
