# NR5307 research wiki

Research notes on the Zyxel NR5307 5G router as shipped by Odido (Klik&Klaar), firmware
V1.00(ACJG.1)NR53_b17D0430. Goal: understand the hardware, flash and firmware well enough to write an article.

## How this wiki works

- **[findings.md](findings.md)** — numbered ledger of everything we learned (F-001, F-002 …), each with confidence and
  evidence. Article claims should cite these IDs.
- **[open_questions.md](open_questions.md)** — what we still want to know (Q-001 …). Close a question by linking the
  finding that answers it.
- **[log.md](log.md)** — dated research log: what we did, in order.
- **[sources.md](sources.md)** — where every piece of evidence lives (dumps, extracted files, decompiled code, forum
  threads).
- **pages/** — one topic per page, detailed explanations.

Confidence labels: **confirmed** (seen in decompiled code, a script, config, or measured on the device),
**likely** (strong string/symbol evidence), **guess** (plausible, not yet checked).

Rules:
- Never paste passwords, password hashes, private keys, the ACS login, IMEI/IMSI/serial or other per-unit secrets into
  the wiki. Describe where they are and how they are derived instead.
- Every change made to the device is recorded in `../BASELINE_before_root.md` with its undo command first.
- Prefer offline analysis of the dump; read-only commands only on the live device unless a change is agreed.

## Pages

| Page | Topic |
|---|---|
| [00-overview](pages/00-overview.md) | How the firmware works, end to end (first-round summary) |
| [01-flash-layout](pages/01-flash-layout.md) | eMMC partitions, A/B slots, bootloaders, secure boot state |
| [02-persistent-data](pages/02-persistent-data.md) | What is stored in /data (xdata, xlog, xnvfile) and what the logs reveal |
| [03-odido-customisation](pages/03-odido-customisation.md) | Everything Odido changes vs Zyxel defaults; GUI flags |
| [04-config-crypto](pages/04-config-crypto.md) | Config/backup/ROM-D encryption and key derivation |
| [05-cellular-live](pages/05-cellular-live.md) | Modem capabilities measured on the device (bands, SIM lock, CA) |
| [06-firmware-format](pages/06-firmware-format.md) | Update image format, FOTA protocol, multiboot protocol |
| [07-web-security](pages/07-web-security.md) | zhttpd endpoints, auth, privilege gating, input handling |
| [08-wifi](pages/08-wifi.md) | MT7990 Wi-Fi: why Wi-Fi 7 / 6 GHz are off, driver config |
| [09-our-changes](pages/09-our-changes.md) | Root method used, persistence, undo |
| [10-verification](pages/10-verification.md) | Bugs tested on the device (round 3) |
| [11-decompilation](pages/11-decompilation.md) | All vendor code decompiled; sink index |
| [12-at-daemon](pages/12-at-daemon.md) | AT daemon on TCP 17171: commands, firmware download, memory bugs |
| [13-upnp](pages/13-upnp.md) | zupnp / libclinkc: port mapping, injection, CallStranger |
| [14-easymesh](pages/14-easymesh.md) | EasyMesh / IEEE 1905 stack |
| [16-zysh-test-tools](pages/16-zysh-test-tools.md) | zysh, factory/test daemons, serial console, buttons |
| [17-sinks-and-crashes](pages/17-sinks-and-crashes.md) | Shell sinks reachable by admin; zhttpd crash root causes |
| [22-kernel-modules](pages/22-kernel-modules.md) | Vendor kernel modules: packet parsers, netlink/proc/ioctl surface (round 8) |
| [18-wifi-driver](pages/18-wifi-driver.md) | mt_wifi.ko over-the-air parsers: Multi-Link heap overflow, RRM stack write (round 8) |
| [23-version-history](pages/23-version-history.md) | b7→b9→b11→b17 diff: timeline, config, bands, security fixes, downgrade (Q-010) |
| [15-tr069-gnss](pages/15-tr069-gnss.md) | TR-069 attack surface from a fake ACS, connection requests, GNSS/AFC (round 5) |
| [20-web-uploads](pages/20-web-uploads.md) | Upload/file handlers: firmware, restore filter, ROM-D, certificates, ZyEE, multipart parser (round 8) |
| [19-tr069-parsers](pages/19-tr069-parsers.md) | TR-069 HTTP/Digest/XML/RPC parsers, Inform contents |
| [21-mapd-1905](pages/21-mapd-1905.md) | mapd TLVs and remaining 1905 parsers |
| [23-version-history](pages/23-version-history.md) | b7 → b9 → b11 → b17: what changed |
| [24-wapp](pages/24-wapp.md) | wapp daemon review: no IAPP/listener, WPS backhaul shell sink, MSCS over-read (Q-024/026) |
| [25-hardening-and-tweaks](pages/25-hardening-and-tweaks.md) | meta_tst trigger verdict, DNS logging off, history cleanup, Wi-Fi 7 plan (Q-014/016/017) |
| [26-acs-credential-threat](pages/26-acs-credential-threat.md) | external research: Axiros CVEs, o2 precedent, TR-069 guidance on per-device credentials |
