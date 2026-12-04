# Decompilation of all vendor code

Done 4 Dec 2026 with Ghidra 12.2 headless in WSL (4 parallel lanes, ~20 minutes).

## Scope
- 1,411 ELF files in the rootfs; `lib64/` and `usr/lib64/` are byte-identical copies of `lib/` and `usr/lib/`.
- Files were mapped to OpenWrt packages via `/usr/lib/opkg/info/*.list`. Vendor packages (Zyxel, MediaTek, Quectel,
  plus vendor kernel modules) were selected; stock open-source packages (busybox, openssl, dnsmasq, iptables, …) were
  skipped because their source is public. Package list: `artifacts/decompile_queue.tsv`.
- Result: 215 C files, 42,839 functions, 89 MB:
  - `decompiled/*.c` — first rounds (zcmd, zhttpd, zhttpd_full, zhttpd_rest_full, periodic_FOTA, zyMultiboot,
    chkinfo, libzcfg_fe_dal, libzcfg_be, libzyenckey, libzyflash, libzyutil, zywifid, libzywl_001_qtl, libql_wifi_api)
  - `decompiled/all/*.c` — 202 further vendor programs, libraries and 17 kernel modules (incl. `mt_wifi.ko`,
    10,076 functions), e.g. `cm`, `cmctl`, `libmmm`, `libvdr_mtk_module`, `ztr69`, `libztr69`, `zysh`, `zycli`,
    `atcid`, `atci_service`, `esmd`, `zupnp`, `wapp`, `mapd`, `zy1905App`, `wwanbackupd`, `smscmd`, `httpdiag`,
    `ftpdiag`, `mtk_dut`, `wfa_dut`, `meta_tst`, `mnld`.
- Scripts: `artifacts/ghidra_scripts/` (ExportDecomp.java, lane.sh, queues, build_index.py).

## Index
`decompiled/index/`:
- `functions.tsv` — every function with file, address and length.
- `sinks.tsv` — 4,071 call sites of command execution (`system`, `popen`, `exec*`, `zos_formsys`, `zcfg_system`)
  and unsafe string functions (`strcpy`, `strcat`, `sprintf`, variable format strings).
- `summary.md` — per-file counts, sorted by number of sinks.

Top files by sinks: libzcfg_be (1,117), mtk_dut (1,114), zywifid (186), wfa_dut (175), wapp (155), mt_wifi.ko (136),
zhttpd_full (108), wwanbackupd (59), libclinkc (57), libztr69 (52).

## Notes
- `zos_formsys` does not use a shell for `;` (F-910), so its call sites are lower risk than `system`/`popen`.
- `mtk_dut`, `wfa_dut`, `sigma_dut` are Wi-Fi certification test daemons with heavy `system()` use; they were not
  listening during the round-3 port scan (F-905). Whether anything can start them is open (Q-017).
