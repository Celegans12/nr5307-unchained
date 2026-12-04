# Open questions

Format: ID — question — owner page — status. Close by linking the answering finding.

- **Q-001** — What is in each of the 43 partitions (preloader, lk, tee, spmfw, sspm, dpm, medmcu, mcupm, pi_img, connsys_gnss, expdb, seccfg, boot_para, misc, raw1/2, qraw)? — 01 — answered (F-101…F-113, F-3101, F-3108)
- **Q-002** — Is secure boot enforced (seccfg lock state, preloader/lk signature checks)? Could a self-built image boot? — 01 — answered: signed chain + no fastboot unlock (F-104…F-108), eFuse off (F-1802), non-public key and lk/dm-verity enforcement (F-3102…F-3107)
- **Q-003** — What does /data hold beyond config: logs history (xlog), Odido pushes, previous firmware versions, crash dumps? — 02 — answered (F-201…F-214, F-3201…F-3207); Apr 2025 image narrowed to an unreleased pre-b17 build (F-3206)
- **Q-004** — Odido changes and GUI flags — 03 — answered (F-301…F-312), live-verified (F-3403)
- **Q-005** — How exactly are config backups, ROM-D and `_encrypt_` values encrypted; can the owner decrypt their own backup? — 04 — answered (F-401…F-409)
- **Q-006** — Does the modem hardware support B8/B20/B28/n28 (query modem, not Zyxel list)? Is a SIM lock active? Current band mask, CA combos, SA whitelist. — 05 — answered (F-501…F-510); SA and IMS answered (F-3401)
- **Q-007** — Exact firmware image header layout (0x17c bytes), checksums, model/firmware IDs, encryption; FOTA request/response format; multiboot packet format. — 06 — answered (F-601…F-611); minor header words unknown
- **Q-008** — Which zhttpd paths are reachable without login; do DAL oids without a page name skip privilege checks; how is the session key generated? — 07 — answered from code (F-701…F-717); lab verification pending
- **Q-009** — Why is Wi-Fi limited to Wi-Fi 6; is there a 6 GHz radio; what do the MT7990 .dat files and driver say? — 08 — mostly answered (F-801…F-811); live phymode answered (F-3402); antenna count needs physical inspection; b17 Wi-Fi fix see page 23
- **Q-010** — Downgrade possible? — 06/01/23 — answered: very likely yes (F-2503/F-2504); not tested

## New (round 2)
- **Q-011** — Why no 5G SA? — 05 — answered: modem allows SA; network/SIM-side (F-3401)
- **Q-012** — Secure boot enforced? — 01 — answered: eFuse off (F-1802), but lk verifies with a non-public project key (F-3102…F-3105); preloader is the unverified root (F-3107)
- **Q-013** — Verify F-701/F-702/F-703 safely on our own unit. — 07 — done (F-901…F-911); F-703 lockout not tested by Claude (needs deliberate wrong-password logins)
- **Q-014** — Can Wi-Fi 7 (11be, 4x4, 160 MHz) be enabled persistently and does it improve throughput? — 08 — plan ready, not applied (page 25, F-3308…F-3311): no gain for the owner's Wi-Fi 6E laptop; needs owner OK
- **Q-015** — Enable B8/B20/B28/n28 via the preferred-band list and measure the effect. — 05 — done: enabled and verified in the modem, no gain at this site, reverted to Auto (see page 05 / log)
- **Q-016** — Can the DNS-query logging to flash be switched off persistently (privacy, flash wear)? — 02 — answered (F-3305, F-3306, F-3312): reversible `/xdata/privacy.sh` on page 25, not applied
- **Q-017** — Can anything start the Wi-Fi test daemons? — 11 — answered (F-1606…F-1608, F-3301…F-3304): trigger not reachable
- **Q-018** — atcid/atci_service review — 10/11 — answered (F-1201…F-1212); verify F-1204/F-1206 safely
- **Q-019** — zhttpd crash root causes — 07 — answered (F-1709…F-1711)
- **Q-020** — admin-reachable shell sinks — 07/11 — answered (F-1701…F-1708); verify F-1704/F-1705 with markers
- **Q-021** — done (F-1801…F-1806) — Verify on device (safe): AT test/read forms (`AT+QXQCN=?`, `AT+QFOTADL=?`, `AT+QBOOTCTRL=?`, `AT+QSECBOOT="status"`), UPnP mapping list + one reversible mapping, marker tests for F-1301/F-1704/F-1705. — 10 — done
- **Q-022** — Does secure boot/dm-verity reject a modified rootfs? — 01/12 — answered: eFuse secure boot off (F-1802); unsigned archive accepted by sysupgrade (F-1903); whether the signed boot image's dm-verity root hash would block a modified rootfs (vs. replacing boot too) answered from code: dm-verity blocks a modified rootfs unless boot, lk and the preloader are replaced too (F-3104…F-3107); untested by design

## New (round 8)
- **Q-023** — Does the MT7990 pass other networks' beacons to mt_wifi.ko in AP mode (decides F-2001 over-the-air reachability)? What do the two gating adapter flags mean? — 18 — answered (page 18 §7: driver side confirmed open, firmware filter likely pass-through; F-3001…F-3005)
- **Q-024** — Which daemon (if any) handles 802.11k neighbor requests instead of the driver (F-2003)? — 18 — answered: none; the driver handles them (F-2906, F-3006; page 18 §7.2)
- **Q-025** — Verify F-2201 — 20 — done (F-2701, F-2702)
- **Q-026** — wapp (MediaTek wappd, CVE-2024-20017 class) not yet reviewed. — 14/18 — answered (F-2901…F-2907): no IAPP, no listener; new shell sink F-2903

## New (round 11) — street-side / over-the-air
- **Q-027** — Street-side attack surface not yet tested over the air: (a) Wi-Fi deauth + handshake capture (PMF optional) → offline cracking of the Wi-Fi password, WPA3-transition downgrade; (b) live test of F-2001/F-2003 reachability (needs a monitor/injection-capable adapter, not the laptop's Killer card); (c) cellular side: fake 4G/5G cell, incoming SMS / cell broadcast handling, ACS/FOTA without TLS checks (F-2101…) seen from the network path; (d) physical UART/USB (needs the case opened). — 18/05 — open; code side partly covered (F-2001…F-2006, Q-023/Q-024/Q-026 agents)

## New (round 12) — shared ACS credentials
- **Q-028** — Does Odido's ACS bind the claimed identity (serial/IMSI) to the SIM or its management-APN address? Can one subscriber reach another (TCP 7547) on the management APN? Is the ACS reachable outside the management APN? Which AXESS version (CVE-2024-56316)? — 15/26 — only answerable by Odido; asked in the CVD report. Not to be tested.
