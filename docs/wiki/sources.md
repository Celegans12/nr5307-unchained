# Sources

All paths relative to `<project>\`.

## From the device (4 Dec 2026)
- `flash_dump_20261204/mmcblk0_full.bin` — full eMMC user area (3,909,091,328 bytes), plus `mmcblk0boot0.bin`, `mmcblk0boot1.bin`; `SHA256SUMS.txt`; `partition_map.txt` (partition table, by-name links, kernel cmdline); `modem_sha256.txt` (on-device hashes used for verification). Two rw data partitions were mounted during the dump.
- `firmware_fs/rootfs_b17D0430.tar` and `firmware_fs/rootfs/` — read-only root filesystem (slot b) copied over SSH.
- `firmware_fs/runtime/` — runtime `/etc`, `/var/lib/lxc` as generated at boot.

## Derived
- `decompiled/*.c` — Ghidra 12.2 output (zcmd, zhttpd, periodic_FOTA, zyMultiboot, libzcfg_fe_dal.so, libzcfg_be.so, libzyenckey.so, libzyflash.so, libzyutil.so). Scripts in `artifacts/ghidra_scripts/`. Ghidra project in WSL `~/ghidra_projects/nr5307`.
- `artifacts/round1_*` — first-round agent working files (string dumps, DAL table, factory defaults, extracted modem partitions in `round1_cell/img`).

- `decompiled/all/*.c` — 202 further vendor binaries/modules; `decompiled/index/` — function and sink index (see page 11).
- `artifacts/r3_verify/` — round-3 test outputs and zhttpd core dumps (private: contains identifiers).

## External
- Tweakers: [Odido Klik&Klaar thread](https://gathering.tweakers.net/forum/list_messages/2268550), [NR7302 thread](https://gathering.tweakers.net/forum/list_messages/2295410), [Tips & tricks NR5307 (tikketak)](https://gathering.tweakers.net/forum/list_messages/2334782).
- antennekaart.nl — mast data (serving site; location withheld).
- `firmware_images/*.bin` — four genuine Odido NR5307 images (b7D0528, b9D0806, b11D0326, b17D0430) from tikketak's share (https://cloud.disroot.org/s/4k37my2orP94cWy), downloaded 4 Dec 2026 with the owner's permission; signatures verified; `artifacts/fw_diff/` holds decrypted partitions, rootfs hash lists and the decrypt/unpack scripts; extracted rootfs trees in WSL `~/fwx/<ver>/root`.
