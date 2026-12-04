<div align="center">

# NR5307 Unchained

**A 5G home modem from a Dutch telco, a teardown of its firmware, and one password shared by every unit.**

Security research on the Zyxel NR5307 as shipped by Odido for *Klik&Klaar* fixed-wireless internet
(firmware `V1.00(ACJG.1)NR53_b17D0430`).

![status](https://img.shields.io/badge/disclosure-in%20progress-orange)
![firmware](https://img.shields.io/badge/firmware-b7%20%E2%86%92%20b17%20compared-blue)
![findings](https://img.shields.io/badge/findings-330%2B-red)
![license](https://img.shields.io/badge/license-MIT%20%2F%20CC%20BY--SA-lightgrey)

</div>

> [!CAUTION]
> **Coordinated disclosure is in progress.** The findings here have been (or are being) reported to Zyxel PSIRT
> and to Odido. This repository stays private until the agreed disclosure period has ended. Do not share it.

---

## Table of contents

- [What this is](#what-this-is)
- [The short version](#the-short-version)
- [What Odido configured](#what-odido-configured)
- [What is in the firmware](#what-is-in-the-firmware)
- [What is fine](#what-is-fine)
- [Protecting your own unit](#protecting-your-own-unit)
- [Repository layout](#repository-layout)
- [Method and ground rules](#method-and-ground-rules)
- [Credits](#credits)
- [License and disclaimer](#license-and-disclaimer)

---

## What this is

The NR5307 is the indoor 5G router Odido hands out (and later sells) with its Klik&Klaar fixed-wireless
subscription. Under the hood: OpenWrt 21.02.7, Linux 5.4, a MediaTek T830 with a Quectel RG620T-EU 5G module,
MediaTek MT7990 Wi-Fi, and Zyxel's zcfg/TR-181 configuration stack on top.

We rooted one unit (with the method from tikketak's
[Tips & tricks topic](https://gathering.tweakers.net/forum/list_messages/2334782) on Tweakers), dumped its
full 3.9 GB eMMC, ran Ghidra over 215 vendor binaries and kernel modules (42,839 functions), compared four
firmware releases, and verified on the device whatever could be verified safely. Everything was written down
as we went. This repo is that notebook.

## The short version

| | Finding | Who can use it | Severity |
|---|---|---|---|
| 1 | One TR-069/ACS username and password for **every** unit, in plain text in the firmware; the ACS certificate is not checked and the ACS may run scripts as root | anyone who can sit between modem and ACS, or reach the ACS | High |
| 2 | Unauthenticated AT service on TCP 17171 (root): modem control, **arbitrary firmware download + sysupgrade**, and a PC-control overflow | any device on LAN / main Wi-Fi | Critical |
| 3 | The customer `admin` account can read the ACS password and write supervisor settings through a generic web-API handler | anyone with the admin password | High |
| 4 | Every DNS query of the household is archived to flash hourly; a factory reset clears neither this nor the previous customer's logs | next owner, anyone with root | Privacy |
| 5 | Secure boot off in eFuse; the preloader is unverified; downgrades likely accepted | combines with 2 | High |
| 6 | Over-the-air Multi-Link beacon heap overflow in `mt_wifi.ko` (likely reachable, not tested over the air) | anyone in radio range | Possibly high |
| 7 | Per-device secrets (incl. the Zyxel Cloud private key) protected by a key that is identical in every firmware | anyone with a copy of the data partition | Medium |

The full list with evidence lives in [`docs/wiki/findings.md`](docs/wiki/findings.md); the reports we sent are in
[`disclosure/`](disclosure/).

## What Odido configured

A large part of this is operator configuration, not Zyxel code:

- **Shared ACS credentials** in `/etc/rom_convert` (added in b11), no client certificate, no per-device secret:
  the ACS can only tell units apart by serial number and IMSI, both of which follow guessable patterns.
- `X_ZYXEL_CheckCertificate=false` and `DownloadScriptTR69=true`.
- The ACS raised the inform interval from daily to **hourly** (ParameterKey `AXTRACT PII`, most likely
  *Periodic Inform Interval*) and reads the Wi-Fi statistics including connected devices every session.
- Refurbished units are handed out with the previous customer's connection and power logs still on flash.
- The internet APN gets a **public IPv4 address**; only the final `INPUT` drop rule keeps the device off the internet.

See [`docs/wiki/pages/03-odido-customisation.md`](docs/wiki/pages/03-odido-customisation.md),
[`15-tr069-gnss.md`](docs/wiki/pages/15-tr069-gnss.md) and
[`26-acs-credential-threat.md`](docs/wiki/pages/26-acs-credential-threat.md).

## What is in the firmware

Start at the [wiki index](docs/wiki/README.md). Highlights:

| Topic | Page |
|---|---|
| Flash layout, boot chain, signing keys | [01](docs/wiki/pages/01-flash-layout.md) |
| What survives on `/data` (and a factory reset) | [02](docs/wiki/pages/02-persistent-data.md) |
| Firmware image format and decryption | [06](docs/wiki/pages/06-firmware-format.md) |
| Web server and API | [07](docs/wiki/pages/07-web-security.md) |
| Wi-Fi, and why it runs Wi-Fi 6 on a Wi-Fi 7 chip | [08](docs/wiki/pages/08-wifi.md) |
| The AT daemon | [12](docs/wiki/pages/12-at-daemon.md) |
| Wi-Fi driver over-the-air parsing | [18](docs/wiki/pages/18-wifi-driver.md) |
| Four firmware versions compared | [23](docs/wiki/pages/23-version-history.md) |
| Open questions | [open_questions.md](docs/wiki/open_questions.md) |

## What is fine

- No inbound service is reachable from the internet in the shipped configuration.
- Guest Wi-Fi is firewalled from the AT service.
- The GNSS daemon and the AFC client verify TLS correctly.
- `wapp` has no IAPP code, so the CVE-2024-20017 path is absent.

## Protecting your own unit

With root, the most useful changes are documented and reversible:
[`docs/wiki/pages/25-hardening-and-tweaks.md`](docs/wiki/pages/25-hardening-and-tweaks.md)
(restrict the AT port, switch off TR-069 and the management APN, stop DNS logging, wipe old logs, UPnP off).
Every change we made to our own unit, with its undo, is in [`docs/our-changes-baseline.md`](docs/our-changes-baseline.md).

## Repository layout

```
docs/wiki/            the research wiki: findings ledger, open questions, log, sources, 27 topic pages
docs/our-changes-baseline.md   every setting we changed on our unit and how to undo it
disclosure/           reports to Zyxel PSIRT (EN) and Odido (NL), and the draft Tweakers post (RML)
tools/fw/             unpack, verify and decrypt firmware images; diff helpers
tools/ghidra/         headless Ghidra export and sink-index scripts
tools/keys/           boot-chain public-key extraction and comparison
```

## Method and ground rules

- All research was done on our own unit, from our own network.
- No operator infrastructure was tested. The shared ACS credentials were never used.
- Every device change was recorded first and undone afterwards; nothing was flashed.
- No exploit code is published.

## Credits

- **tikketak** on Tweakers, for the root method, the ZyEE persistence trick and the firmware archive.
- The people in the [Klik&Klaar](https://gathering.tweakers.net/forum/list_messages/2268550) and
  [NR7302](https://gathering.tweakers.net/forum/list_messages/2295410) topics.

## License and disclaimer

Code in `tools/` is MIT licensed ([LICENSE](LICENSE)). Documentation is CC BY-SA 4.0 ([LICENSE-docs](LICENSE-docs)).
This repository contains no vendor firmware, binaries or decompiled vendor code. Zyxel, Odido, MediaTek, Quectel
and Axiros are trademarks of their owners; this project is not affiliated with any of them. Modifying your router
is at your own risk.
