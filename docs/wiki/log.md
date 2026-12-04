# Research log

## 2026-12-04
- Read all 10,869 posts of the Tweakers Klik&Klaar and NR7302 threads; read the 26-post tikketak Tips & Tricks topic.
- Read-only review of modem settings via the web API; turned WPS off and set LAN DNS to 1.1.1.1/9.9.9.9.
- Identified serving mast: Odido rooftop site nearby (location withheld), 10 Gbps fibre; repositioned modem to the window (n78 RSRP −83 → −68 dBm).
- Rooted via the DDNS cron injection without downloading tikketak's script; SSH key login; recorded baseline first.
- Dumped and verified the full eMMC (3.9 GB) over SSH.
- Disabled TR-069, management APN, periodic FOTA (undo in BASELINE).
- Made SSH persistent with tikketak's ZyEE pre-start hook; first reboot test failed (container Enable flag cleared by a manual stop), fixed, second reboot test passed.
- Copied rootfs; four agents analysed boot/config, web/API, cellular, updates. Ghidra decompiled nine binaries.
- Confirmed in code: optional firmware signature (F-052), DDNS injection path (F-033), WAN-up FOTA gate (F-051), shared ACS login (F-053).
- Started this wiki; second research round launched on Q-001 … Q-010.
- Round 2: eight agents wrote pages 01–08 (flash layout, persistent data, Odido customisation, config crypto, live cellular, firmware format, web security, Wi-Fi). Findings F-101…F-811 merged; F-034 and F-040 corrected, F-022 superseded, F-047 amended. Notable: modem supports B8/B20/B28/n28 (F-503); admin can write any object (F-701); unauthenticated IMEI/serial leak (F-702); DNS queries logged to flash and survive factory reset with previous owner's history (F-203/F-204).
- Round 3 (verification on the device): F-901…F-911. Confirmed: unauthenticated IMEI/cell leak, unauthenticated zhttpd crash, unauthenticated AT-command port 17171 on the LAN, unauthenticated restore-default flag, admin reads ACS passwords and writes supervisor objects, every catch-all write crashes zhttpd; not exploitable: command injection via NSLookup diagnostic (no shell). No WAN exposure. All test changes restored (see BASELINE).
- Decompiled all remaining vendor code: 202 more files (incl. 17 kernel modules) → 215 C files, 42,839 functions; built sink index (`decompiled/index/`). New questions Q-017…Q-020.
- Round 4: band test (F-1001…F-1004); low bands enabled, not used by the network at this site, reverted to Auto.
- Drafted disclosure reports: `disclosure/zyxel_psirt_report_EN.md` (15 issues) and `disclosure/odido_cvd_melding_NL.md` (6 issues + question on TR-069 data collection). Not sent.
- Round 5: six static-analysis agents (pages 12–17), findings F-1201…F-1712 merged; corrected F-711 and the F-902 URL/crash mapping. Biggest: unauthenticated firmware replacement via AT port (F-1204), unauthenticated UPnP command injection (F-1301), ACS-impersonation root via script download (F-1502), admin→root candidates (F-1604, F-1704, F-1705).
- Round 6 verification: secure boot off (F-1802); AT handlers present (F-1803); UPnP add refused on cellular WAN (F-1804); admin→root injection via static route and IPv6 address confirmed with marker files and restored (F-1805/F-1806).
- Disclosure drafts updated with round-5/6 results (Zyxel issues 16–22 + AT addendum; Odido items 7–8).
- Round 7: AT firmware route verified end-to-end without flashing (F-1901…F-1904); atcid busy-loop DoS found and atcid restarted.
- Disclosure drafts updated: AT firmware route verified (Zyxel issue 1, Odido item 8), atcid hang, extra TR-069 paths (ROM-D, Lifemote, http, conn-request password) and GNSS/AFC positives.
- Round 8: downloaded and verified four official images (F-2601…F-2604); static analysis pages 18–23 (Wi-Fi driver, TR-069 parsers, web uploads, mapd, kernel modules, version history), findings F-2001…F-2513 merged. Highlights: beacon heap overflow in mt_wifi.ko (F-2001), ZyEE name → root for any session (F-2201), fake ACS harvests the shared login via Basic auth (F-2107), low bands removed in b9 (F-2505), downgrade very likely possible (F-2504), core bugs present since b7 (F-2510/F-2512).
- Disclosure drafts updated with round 8 (Zyxel issues 23–28 + version history; Odido items 9–10).
- Round 9: ZyEE route verified — admin GET → root (F-2701); delete-path hazard documented (F-2702); cleanup without zyeecmd del, scripttrigger intact.
- Round 10: verified F-2801…F-2806 (serial via UPnP, CallStranger, pre-auth upload to /tmp, non-root → zcmd writes, AT HTTP hang, QXQCN pre-auth PC control).
- Round 10b: admin firmware upload reaches handler (F-2807); admin ROM-D save persists config past factory reset (F-2808); both cleaned.

## 2026-12-04 — round 11: closing open questions
- Five offline agents + live read-only checks. New pages 24 (wapp) and 25 (hardening and tweaks); new sections in pages 01 §9, 02 §8, 18 §7.
- Findings F-2901…F-2907, F-3001…F-3007, F-3101…F-3109, F-3201…F-3207, F-3301…F-3312, F-3401…F-3404.
- Closed: Q-001, Q-002, Q-003, Q-011, Q-012, Q-015, Q-016, Q-017, Q-022, Q-023, Q-024, Q-026. Q-014 plan ready (needs owner OK). New: Q-027 (street-side over-the-air testing).
- Disclosure drafts updated: Zyxel §17 (boot chain), §23 (reachability), new §29–§32; Odido items 4, 5, 8.

## 2026-12-04 — round 12: shared ACS credentials
- Offline analysis (page 15 §12, F-3501…F-3512), external research (new page 26), live read-only checks (F-3601).
- Correction: the internet APN has a public IPv4 address, not CGNAT; inbound is blocked only by the final INPUT DROP (F-3601 corrects F-3404).
- New open question Q-028 (Odido-side only). Disclosure drafts and Tweakers post updated.
