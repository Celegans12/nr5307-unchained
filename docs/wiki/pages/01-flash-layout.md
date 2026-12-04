# eMMC layout, boot chain, A/B slots and secure boot

Analysed offline on 4 Dec 2026 from `flash_dump_20261204/` (full user area `mmcblk0_full.bin`, `mmcblk0boot0.bin`,
`mmcblk0boot1.bin`) and the extracted rootfs. Nothing was run on the device.

Confidence: **[C]** confirmed (parsed from the image, script or code), **[L]** likely (strong string/structure evidence),
**[G]** guess. Offsets are hex, relative to the start of the partition image unless said otherwise.
Working files and scripts: `artifacts/r2_flash/` (`gpt_table.tsv`, `mkimg_headers.txt`, `cert_fields.txt`,
`cert_key_fingerprints.txt`, string dumps of preloader/lk/ATF, and the Python parsers that produced them).

---

## 1. GPT

- Primary GPT header at LBA 1, 128 entries of 128 bytes at LBA 2, usable LBAs 34–7,634,910, backup header at the last
  LBA (7,634,943). Image size 7,634,944 sectors = 3,909,091,328 bytes. [C]
- **Disk GUID is all zeros**; every partition uses the generic *Microsoft basic data* type GUID
  `EBD0A0A2-B9E5-4433-87C0-68B6B72699C7` and no attribute bits. Partition identity is by **name** only (MediaTek
  scatter-file style). Each partition has its own unique GUID (not listed here). [C]
- 43 entries, matching `/proc/partitions` in `partition_map.txt`. [C]

## 2. Partition table

Start/size in 512-byte sectors. "Slot" = A/B pair. Same SHA-256 for every A/B pair of code images (see §4). [C]

| # | Name | Start | Size | Content | Slot | Notes / evidence |
|---|---|---|---|---|---|---|
| – | boot0 (4 MB HW partition) | – | 4 MB | MediaTek **preloader** (`EMMC_BOOT` hdr @0, `BRLYT` @0x200, GFH `FILE_INFO` @0x800) | preloader_a | identical to boot1 (same SHA-256) [C] |
| – | boot1 (4 MB HW partition) | – | 4 MB | same preloader | preloader_b | `bootctrl.sh`: `DEV_PRELOADER_B=/dev/mmcblk0boot1` [C] |
| 1 | misc | 64 | 512 KB | first 2 KB zero; **A/B boot-control struct at 0x800** (magic `BCAB`) | – | §4 [C] |
| 2 | expdb | 1088 | 20 MB | MTK AEE/mrdump exception DB: `MRC0` block @0x1100000, `CLEAR` marker @0x1140000, trailer @0x13ffe00; otherwise empty → no stored crash records | – | [L] (lk: `kedump: expdb_total…`) |
| 3 | nvcfg | 42048 | 1 MB | ext4, last mounted `/mnt/vendor/nvcfg` | – | modem NVRAM config [C] |
| 4 | nvdata | 44096 | 64 MB | ext4, `/mnt/vendor/nvdata` — modem NVRAM (calibration, IMEI records) | – | per-unit data, see page 05/02 [C] |
| 5 | protect1 | 175168 | 8 MB | ext4, `/mnt/vendor/protect_f` | – | modem protected data [C] |
| 6 | protect2 | 191552 | 8 MB | ext4, `/mnt/vendor/protect_s` | – | [C] |
| 7 | mcf1_a | 207936 | 8 MB | ext4 (never mounted on a, last-mount empty) | A | modem config files (MCF) [L] |
| 8 | mcf2_a | 224320 | 8 MB | ext4, `/mnt/vendor/mdota2` | A | MCF OTA files [L] |
| 9 | mcf1_b | 240704 | 8 MB | ext4 | B | differs slightly from _a (rw filesystem) [C] |
| 10 | mcf2_b | 257088 | 8 MB | ext4 | B | [C] |
| 11 | seccfg | 273472 | 512 KB | **entirely zero** (no `AND_SECCFG`/v4 struct) | – | §6 [C] |
| 12 | boot_para | 274496 | 2 MB | MTK *dconfig* partition: first 1 MB (dconfig-data) empty; second 1 MB = DRAM calibration (fast-K) data | – | `/usr/bin/dconfig` strings `boot_para`, `--dconfig-data | --ddr-data`; `/sbin/firstboot` erases it [L] |
| 13 | nvram | 278592 | 40 MB | raw MTK **BinRegion backup** of `/mnt/vendor/nvdata/md/NVRAM/...` (incl. `NVD_IMEI`, `CALIBRAT`) | – | path strings @0x40… [C]; holds per-unit IMEI data — do not publish |
| 14 | connsys_gnss_a | 360512 | 8 MB | MTK image `connsys_gnss` (0x7fc68 B) + cert1/cert2 | A | GNSS connectivity firmware [C] |
| 15 | md1img_a | 376896 | 80 MB | MTK image `md1rom` (0x24e0b34 B, modem ROM) + `md1drdi` (0x10ae160 B) + certs | A | `MOLY.NR16.R2.MD800.MP.V25.2.P47`, built 2024/07/09 [C] |
| 16 | md1dsp_a | 540736 | 10 MB | MTK image `md1dsp` (0x6109b4 B) + certs | A | modem DSP [C] |
| 17 | spmfw_a | 561216 | 1 MB | `spmfw` (0x3573 B) + certs | A | SPM power firmware, `pcm_suspend_20230614` [C] |
| 18 | pi_img_a | 563264 | 1 MB | `pi_img` (0x1d0 B) + certs | A | MediaTek **PICACHU** CPU voltage-calibration/DVFS table, read by mcupm (`picachu_pi_img_load`) — §9 [L] |
| 19 | dpm_a | 565312 | 1 MB | `dpmpm`, `dpmdm`, `dpmpt` + certs | A | DRAM power manager firmware, loaded by lk (`app_load_dpm`) — §9 [L] |
| 20 | medmcu_a | 567360 | 1 MB | `tinysys-medmcu-RV33_A` + 6 `medhw-gc*-pm/dm` images | A | RISC-V media MCU; lk `verify_load_medmcu_image` [L] |
| 21 | sspm_a | 569408 | 1 MB | `tinysys-sspm` (0x6cacb B) | A | system power processor [C] |
| 22 | mcupm_a | 571456 | 1 MB | `tinysys-mcupm-RV33_A` | A | CPU power manager (RISC-V) [C] |
| 23 | lk_a | 573504 | 1 MB | `lk` (0x578cc) + `aee_lk` (0x74760) + `lk_main_dtb` (0x22f19), each with cert1/cert2 | A | Little Kernel bootloader, Quectel tree (`quectel/common/boot/lk/...`) [C] |
| 24 | tee_a | 575552 | 1 MB | `atf` (0x2c600) + certs | A | **ARM Trusted Firmware BL31 only** (§3) [C] |
| 25 | boot_a | 577600 | 32 MB | **Android boot image v2** (`ANDROID!`), cert1/cert2 at 0x629000 | A | §3 [C] |
| 26 | rootfs_a | 643136 | 128 MB | squashfs 4.0 (xz) + dm-verity hash tree | A | §5 [C] |
| 27–37 | connsys_gnss_b, md1img_b, md1dsp_b, spmfw_b, pi_img_b, dpm_b, medmcu_b, sspm_b, mcupm_b, lk_b, tee_b | 905280 … 1120320 | as _a | same images as _a | B | byte-identical to _a [C] |
| 38 | boot_b | 1122368 | 32 MB | as boot_a | B | identical [C] |
| 39 | rootfs_b | 1187904 | 128 MB | as rootfs_a | B | identical; the running root (`dm-0` over p39) [C] |
| 40 | raw1 | 1450048 | 2 MB | all zero | – | unused [C] |
| 41 | raw2 | 1454144 | 2 MB | all zero | – | unused [C] |
| 42 | qraw | 1458240 | 3 MB | **Quectel "rawdata"** records (two copies @0 and @0x40000): module model `RG620T`/`RG620T-EU`, project `RG620TEU00AAR03A03G4G_OCPU_AA04_01.001.01.001`, `prj_ati_ver V01`, `QLDRDISETIDX` | – | preloader `[preloader rawdata_v1.0] read qraw`, lk `quectel,rawdata` [C] |
| 43 | user_data | 1464384 | 2.94 GB | ext4, `/data` (`/xdata`, `/xnvfile`, `/xlog`) | – | see page 02 [C] |

Exact sizes: misc/seccfg 1024 sectors; expdb 40960; nvcfg 2048; nvdata 131072; protect/mcf 16384; boot_para 4096;
nvram 81920; connsys_gnss 16384; md1img 163840; md1dsp 20480; the 1 MB code partitions 2048; boot 65536;
rootfs 262144; raw1/raw2 4096; qraw 6144; user_data 6170496 (`gpt_table.tsv`).

**MediaTek image format** [C]: every code partition except boot/rootfs holds one or more 512-byte MediaTek image
headers (magic `0x58881688`, name, size, ext-magic `0x58891689`, header v1, 16-byte alignment), each image followed by
two signed certificate images named `cert1` (type 0x2000000) and `cert2` (type 0x2000002). The boot image has the same
cert1/cert2 pair appended after the Android image at 0x629000.

## 3. Boot chain

```
BootROM (in SoC, T830 / MT6990)
  │ reads eMMC boot0 (boot1 = second copy): EMMC_BOOT → BRLYT → GFH preloader @0x800
  ▼
Preloader  (boot0/boot1, load 0x200e90, 0x5d058 B incl. signature; build 20250430-020816)
  │ DRAM init (boot_para fast-K data), reads misc bootctrl, seccfg, efuse/SBC state
  │ loads slot images: tee (ATF), sspm/mcupm/dpm/spmfw/pi_img…, lk   ── each cert1/cert2 checked
  ▼
ATF BL31 (tee_x)  v1.6(debug) "MT7990_NR5307_TMNL_ACJG_0102_V100ACJG1NR53b17-dirty", built Nov 19 2024
  ▼
LK (lk_x)  fastboot-capable, A/B aware ([LK_AB]), loads modem (CCCI), medmcu, boot image
  │ verifies boot cert chain (SECLIB_IMG_VERIFY), appends dm-verity table + bootslot to cmdline
  ▼
Linux 5.4.238 (boot_x: gzip Image + DTB, no ramdisk) → init=/etc/preinit → root=/dev/dm-0 (verity over rootfs_x)
```

- **Preloader** [C]: GFH `FILE_INFO` v1: file type 1, flash dev 2 (eMMC), **sig_type 5, sig_len 0x66c**, load
  address 0x200e90, file length 0x5d058, content offset/jump 0x170, max size 0x80000. Further GFH blocks: BL_INFO,
  BROM_CFG (type 7), BROM_SEC_CFG (type 8, all zero), type 0x60 (unknown, zero). Embedded
  `MTK_BLOADER_INFO_v49` names the build `preloader_evb6990_cpe_mt7990_emmc.bin` — the **MediaTek EVB project name**,
  not a Zyxel-specific one. Build time string `20250430-020816` matches the firmware tag b17**D0430**.
  The signed preloader ends at boot0+0x5d858; boot0 continues to 0x60b94 with an unsigned trailer that holds a second
  copy of `MTK_BLOADER_INFO_v49` and copies of the root public key [C]. It is the **stale tail of the older, larger
  b9 preloader** (see §9, F-3101) [C].
- **TEE** [C]: `tee_a/b` contains only an image named `atf` — ARM Trusted Firmware BL31, a **debug build from a dirty
  tree** with Odido's old name in the version string (`…NR5307_TMNL_ACJG…`). No separate BL32 OS image (no OP-TEE,
  Trusty, TEEGRIS, Kinibi); ATF has MediaTek "MTEE" shared-memory hooks only. [L for "no BL32"]
- **LK** [C]: lk + `aee_lk` (crash-dump variant) + `lk_main_dtb`. Fastboot `getvar product` answers
  `evb6990_cpe_mt7990_emmc`. Source paths show Quectel's tree (`quectel/common/boot/lk/app/pin_test`).
  LK contains stale `root=/dev/mmcblk0p24/p26/p39` strings for slot a/b, but the real root comes from the dm-verity
  table (cmdline `root=/dev/dm-0`). [C for strings, G that they are unused]
- **Boot image** [C]: Android boot header v2, page 2048, kernel 0x6052fc bytes (gzip), ramdisk 0, DTB 0x22f19 bytes,
  name `mt6990`, header cmdline `bootopt=64S3,32N2,64N2 dm-mod.create="a,,,ro, 0 69840 verity 1 <rootfs_dev_path> …"`.
  Kernel banner `Linux version 5.4.238 (charlie@ZT193124-PC03) … #0 SMP Tue Nov 19 06:26:17 2024`.
  Live cmdline (from `partition_map.txt`) adds `bootslot=b`, `androidboot.selinux=permissive`, `initcall_debug=1`,
  bootprof times (preloader 823 ms, lk 1716 ms).
- Which stage loads which co-processor image is partly inferred: preloader names `sspm_a` next to "SSPM enable
  sram" [L]; lk has `verify_load_medmcu_image` and the CCCI modem loader (`md_build_ver`, `drdi_version`) [L].

## 4. A/B mechanics

- Slot pairs: preloader (boot0/boot1), mcf1, mcf2, md1img, md1dsp, spmfw, pi_img, dpm, medmcu, sspm, mcupm, lk, tee,
  boot, rootfs, connsys_gnss (`PARTITION_LIST_A/B` in `/lib/upgrade/bootctrl.sh`). Single-copy: misc, expdb, nvcfg,
  nvdata, protect1/2, seccfg, boot_para, nvram, raw1/2, qraw, user_data. [C]
- **Boot-control struct** in `misc` at byte 2048 (`BOOTCTRL_OFFSET`), magic at 2052 = `42 43 41 42` (`BCAB`,
  `is_ab_partition` compares against 0x42434142). Per slot: priority, tries remaining, successful, upgrade type at
  +12..+15 (A) and +17..+20 (B). [C]
- Decoded state in the dump [C]: `misc+0x800: 00000000 42434142 01020000 | 0e 00 01 01 | 00 | 0f 00 01 01`
  → bytes +8/+9 = 01 02 (likely version 1, 2 slots [L]); **A: priority 14, tries 0, successful 1, uptype 1;
  B: priority 15, tries 0, successful 1, uptype 1** → slot B is preferred and marked good, consistent with
  `bootslot=b` in the live cmdline.
- Upgrade types written by `do_upgrade_ab`: 0x04 when a preloader image is in the update, 0x02 otherwise; lk logs
  `[LK_AB] write slot a uptype = 2/4`, `bootctrl_switch_slot`. Max priority 0x0f, max retry 3. [C]
- LK fastboot exposes `set_active:` and getvars `current-slot`, `slot-count`, `slot-successful:a/b`,
  `slot-unbootable:a/b`, `slot-retry-count:a/b`. [C]
- After a good boot `ab_image_sync` clones the running slot to the other one (F-004); the preloader is
  **skipped** in the clone (`Skip clone preloader`), but the updater re-copies the preloader header between boot0 and
  boot1 (`flash_preloader_header`, toggling `/sys/block/mmcblk0bootN/force_ro`). On 4 Dec both slots were identical
  for every code partition (this dump: all `_a`/`_b` code images have the same SHA-256). [C]

## 5. rootfs and dm-verity

- `rootfs_b` = squashfs 4.0, xz, 256 KiB blocks, `bytes_used` 35,757,600, mkfs time 2024-11-19 06:26:17 UTC. [C]
- Verity table (boot header + live cmdline): version 1, data block 4096, hash block 4096, **8730 data blocks**
  (35,758,080 B = squashfs padded to 4 KiB), **hash start block 8731**, sha256 with salt. [C]
- Layout inside the 128 MB partition: `0 … 0x2219fff` squashfs; block 8730 (0x221a000) = verity superblock
  (`verity\0\0`, v1); blocks 8731–8800 = hash tree, 2 levels (1 top block + 69 leaf blocks), ends at 0x2261000;
  rest zero. [C]
- Checked offline: SHA-256(salt‖top hash block) equals the root hash in the cmdline, and the first leaf hash equals
  SHA-256(salt‖data block 0). So the root hash in the signed boot image pins the whole rootfs. [C]

## 6. Secure boot

**What the images carry** [C]
- Every MediaTek image (preloader, tee, lk, lk_main_dtb, aee_lk, all co-processor images, md1img, md1dsp,
  connsys_gnss) and the boot image carries a two-level MediaTek certificate chain (SBC "cert1/cert2"): X.509 v3 DER,
  outer signature `sha256WithRSAEncryption` header with RSASSA-PSS (SHA-256, MGF1, salt 32) signatures, MediaTek
  private OIDs `2.16.886.2454.*`.
  - cert1: issuer/subject `C=AU, ST=Some-State, O=Mediatek` (MediaTek's template), validity 2015-06-04 → 2035-06-04,
    subject key = **root key** (RSA-2048, SHA-256 of modulus starts `0d341acf0703`), extension 1.2 = **image key**
    (RSA-2048, fingerprint `e4c6bfdbe196`).
  - cert2: subject key = image key; 32-byte hashes in OIDs 2.1 and 2.4 (header/body hash [L]).
  - **One root key and one image key are used for every partition**, including boot (`cert_key_fingerprints.txt`).
- The preloader's own signature blob (boot0 0x5d1ec–0x5d858, magic `0xe291f358`) contains the same root key
  (boot0+0x5d30c) and image key (+0x5d518). The root key also sits inside preloader code at boot0+0x5ae04 — the
  software root of trust used for later stages. [C]
- Not a known public MediaTek test key: no match against public reference keys (§9, F-3102).

**What the code does** [L, strings in preloader/lk]
- Preloader and lk both print `[%s] SBC_EN = 1, SEC_LEVEL: %d` → `HW RoT Verify` (compare `pubk_hash` with
  `pubk_hash_fuse`), or `SBC_EN = 0` → `SW RoT Verify [PASS|FAIL]` against the embedded key. The eFuse only selects *which* key
  anchors the check (fuse hash vs. key embedded in preloader/lk); software secure boot is forced on by build config,
  so checks run with SBC off too (§9, F-3103/F-3104).
- Per-image checks: `CERT VERIFY, part = %s, img = %s`, `cert chain vfy pass/fail`, `image %s header auth`,
  `image %s auth pass/fail`, `PSS verify fail`, `SOCID not found` (per-chip binding is supported; the SOCID field
  2.6 in cert2 is an empty 1-byte value [L] → images are not bound to one chip).
- lk has an LTE/MD path: `set LTE default MD pubk_hash`, `WRITE MD PUBK HASH` → the modem image key hash is handed
  to the modem via an ATF SMC.
- Preloader security policy: `[SEC_POLICY] sboot_state`, `lock_state`, `lock_state(default)`, per-partition policy
  names (`preloader`, `system`, `md1img`, `md1dsp`, `md1arm7`, `md3img`), `S-CHIP` / `NS-CHIP`.
  `Tool connection is unlocked`, `BR META BOOT`, `seclib_brom_meta_mode` exist (META/factory modes).

**seccfg / lock state** [C for the data, L for the effect]
- `seccfg` (p11, 512 KB) is **all zero**: no `AND_SECCFG` v3 header, no v4 `0x4D4D4D4D` header, no lock_state byte.
  The preloader will log `READ SECCFG fails` and fall back to `lock_state(default)`; lk logs
  `Get seccfg info fail … (can be ignored)`. The default (MediaTek "LKS_DEFAULT", treated as locked on MP devices) is
  used. [G for the exact default value]
- **Not unlockable via fastboot**: lk's fastboot command table has only `getvar:`, `reboot`, `reboot-bootloader`,
  `reboot-fastboot`, `continue`, `set_active:` and `oem dump_pllk_log`. There is no `flash:`, `erase:`, `download:`,
  `flashing unlock` or `oem unlock` string anywhere in lk. [C for absence of strings, L for "no unlock path"]
  Lock-state names in lk: `unknown`, `locked`/`unlocked` (shared string), `voided`.
- Practical meaning: with root, every partition can still be written from Linux (that is how `sysupgrade` works).
  *Superseded by §9:* SBC is off (F-1802), but lk and preloader still verify with their embedded root key, so a
  modified lk/boot/rootfs fails unless the (BootROM-unverified) preloader is replaced too. [L]
- **How to settle SBC read-only on the device** (not done — offline rule): the kernel has the MediaTek preloader/lk
  log driver (`pl_lk_log_show` in the kernel image); `grep -E 'SBC|SEC_POLICY|RoT|lock_state' /proc/pl_lk` (path
  per MTK convention [G]) should print the actual `SBC_EN`, `sboot_state` and `lock_state`.

## 7. Anti-rollback

- **Mechanism exists in code** [L]: preloader `pl ver check, (id, ver)`, `OTP ver:%d`,
  `VER:(verk,verc,otp)=(%d, %d, %d)`, `update tf version(%d->%d)`, `bypass update`; lk
  `ver:(group,verk,verc,otp,max)`, `OTP ver: %d, ver: %d`, `sec_otp_segment`. I.e. each image's key-cert version
  (verk) and content-cert version (verc) are compared with a counter in OTP (eFuse or eMMC OTP/RPMB [G]), and the
  counter is raised when a newer image boots.
- **Values in this firmware** [C for values, G for field meaning]: in every cert1/cert2 of every image all
  integer fields are 0 except OID 2.5 (0 for lk/tee/sspm/mcupm/pi_img, 1 for the rest; probably the image *group*) and
  OID 3.2 (1 everywhere; probably a format/type field). The field most likely to be the image version (OID 2.2,
  present in both certs) is **0 everywhere**. Preloader GFH `file_ver` = 1.
- Consequence: if 2.2 is the version, the OTP counter can never have been raised above 0 by b17D0430, so older
  official images (b7/b9) signed with version 0 would pass the bootloader's anti-rollback check. This cannot be
  confirmed without an older image to compare its cert fields. [G]
- The Linux-side updater (`zcmd` → `sysupgrade` → `bootctrl.sh`) has no version comparison (F-052, page 06). [C]

## 8. Other notes

- `md1img` contains `MOLY.NR16.R2.MD800.MP.V25.2.P47` (build 2024/07/09) — **P47, not P29** as F-040 says. [C]
- The kernel cmdline sets `androidboot.selinux=permissive`; ATF is a debug build. [C]
- `expdb` holds no crash dump; `raw1`/`raw2` are empty; `boot_para` and `nvdata` are erased by `/sbin/firstboot`. [C]
- Per-unit data lives in `nvdata`, `nvram` (IMEI records), `protect1/2`, `qraw` (Quectel rawdata) and `user_data`.
  Treat dumps of these as private.

## Open
- SBC eFuse state and live `lock_state` (needs one read-only look at the preloader/lk log on the device).
- Meaning of each `2.16.886.2454.*` OID (would need decompiling the cert parser in lk; lk is probably 32-bit ARM
  (`arch/arm/mmu_lpae.c` path) [G], load address not yet found).
- Cert fields of an older firmware (b7/b9) to settle anti-rollback.
- ~~Purpose of the unsigned trailer in boot0~~ — answered in §9 (stale b9 preloader tail).

## 9. Signing keys and boot-chain enforcement (round 11)

Static analysis on 4 Dec 2026 of the b17D0430 preloader/lk (Ghidra, lk loaded at 0xDA200000, preloader at 0x200e90) and
the boot0 dump. Nothing was run on the device. Files: `artifacts/r11_keys/` (`keys_extract.py`, `cmp_public_keys.py`,
`public_key_compare.txt`, the two public moduli `key_*.n.hex`, lk decompilation `lk_b17_secpolicy_decomp.c`,
`lk_b17_secstate_decomp.c`, Ghidra scripts, and MediaTek's public `sec_policy.c` for comparison).

### 9.1 Signing keys (Q-012)

- Root key: RSA-2048, e=65537, SHA-256(modulus) `0d341acf0703…`; image key: RSA-2048, e=65537, `e4c6bfdbe196…`. The same
  pair signs every image in b7, b9, b11 and b17 (F-2503). [C]
- Embedded copies: preloader code (b17 file offset 0x5a604 = boot0+0x5ae04) and the preloader signature blob; **lk has
  its own copy inside its code** (lk_a +0x56d50, inside the `lk` image), used for lk's checks. [C]
- Compared with exact modulus equality (both byte orders) against ~45 distinct 2048-bit moduli (plus 1024/3072-bit
  ones) from public sources: mtkclient (`sla_keys.py`, `mtk_crypto.py`, `cryptutils.py`), MediaTek lk2 GPL tree
  (`Gigaset-dev/lk2`, incl. the `evb6890v1_64_cpe` CPE reference `oemkey.h`), public MTK preloader/lk trees
  (`svoboda18/preloader`, `svoboda18/lk` incl. MTK's default `IMG_AUTH_KEY.ini`/`VERIFIED_BOOT_IMG_AUTH_KEY.ini`,
  `sec_key.h` for mt6580/6739/6761/6768), mt8163 and mt6797 lk `oemkey.h`. GitHub code search and web search for the
  first 8 bytes of both moduli: no hits. **No match.** [C for the comparison]
- Verdict: the keys are **not** any public MediaTek/Quectel test key we could find; most likely a project key generated
  by Quectel or Zyxel (cert subject is MediaTek's template `O=Mediatek`, so the cert text says nothing about the owner).
  This does not prove the private key is well guarded. [L]

### 9.2 What the boot chain enforces with SBC off (Q-022)

- **Software secure boot is forced on at build time.** Preloader `AND_SECCTRL_v` block (file 0x3d0): cfg_ver 1,
  `m_sec_usb_dl` = 0x22 (S-USBDL only on secure chips), **`m_sec_boot` = 0x11 = `ATTR_SBOOT_ENABLE`** (MediaTek
  `cust_sec_ctrl.h`: 0x00 disable, 0x11 enable, 0x22 only on S-chip). lk's own sboot config word = 0x11. [C for values]
- lk `get_sboot_state` (FUN_da233c90): 0x11 → sboot_state 1 regardless of eFuse; 0x22 → read SBC fuse
  (reg 0x51d50060 bit 1); 0 → 0. Preloader has the same logic (FUN_00244e90). [C lk, L preloader]
- lk lock state (FUN_da230c7c): "locked" unless seccfg says `LKS_UNLOCK` (3) and was read OK. seccfg is all zero
  (§6) → **locked**. [C code, L runtime]
- lk policy table is MediaTek's reference table unchanged: for every partition (boot, lk, preloader, tee, md1img,
  md1dsp, dpm, sspm, mcupm, spmfw, medmcu, connsys_gnss, rootfs, mcf, logo, recovery, default) the values are
  SBC-dis/lock 0, SBC-dis/unlock 2, **SBC-en/lock 1 (verify)**, SBC-en/unlock 2 — byte-identical in meaning to
  `platform/mediatek/*/sboot/sec_policy.c` in MediaTek's public lk2. With sboot_state 1 + locked, **every image lk
  loads is verified.** [C]
- How lk verifies with SBC fuse = 0 (FUN_da232f14): "SW RoT" — compares the cert1 root key with the key embedded in lk;
  mismatch → error 0x101017. Then cert chain, header hash and body hash (FUN_da233e3c/234104/2341ec). [C]
- Failure handling: the boot-image loader (FUN_da219284) and the generic partition loader (FUN_da229b2c) call a
  non-returning panic (FUN_da223370) on any cert/hash failure → lk does not boot it; A/B retry would then fall back to
  the other slot. [C for the panic call, L for the slot fallback]
- Preloader → lk/tee/co-processors: same seclib strings (`SBC_EN = 0` → `SW RoT Verify [PASS|FAIL]`, `cert chain vfy
  fail`, `img vfy`) and the same 0x11 config → preloader verifies lk and the others against its embedded key. [L]
- BootROM → preloader: with SBC fuse off the BootROM does not check the preloader signature (MediaTek SBC design;
  `[EFUSE] WARNING: by pass pl_sbc check`). **The preloader is therefore the unanchored root of trust.** [L]
- Kernel → rootfs: lk takes `dm-mod.create=` from the (signed) boot header (`get_dm_verity_cmd_in_bootopt`,
  `append_dm_verity_to_kcmdline`). Table: `verity 1 … 4096 4096 8730 8731 sha256 <root hash> <salt>` with **no
  optional args** (no `ignore_corruption`, `restart_on_corruption`) → a changed data block returns EIO when read. A
  modified rootfs with the original boot image fails (§5, F-108). [C table, L runtime effect]

**What an attacker who can flash every partition (F-1903) can and cannot do persistently** [L, static, untested]

| Change | Result |
|---|---|
| rootfs only | fails dm-verity (EIO on changed blocks) → boot breaks or slot falls back |
| boot.img (kernel/cmdline/verity hash) | lk SW-RoT/hash check fails → panic → fallback |
| lk, tee, modem, co-processor images | preloader/lk verification fails |
| any **official signed** image set (b7/b9/b11/b17) | accepted (same key, versions 0) → downgrade works (F-2504) |
| unverified data partitions (user_data, nvdata, nvram, protect1/2, misc, boot_para, qraw, expdb, mcf) | accepted; `/data` persistence routes stay open |
| **preloader** (boot0/boot1, written by the updater with uptype 4) | not checked by BootROM (SBC off). A patched preloader (e.g. `m_sec_boot` 0x11→0x00 at file 0x3e8, or own root key) disables/replaces verification of lk; a patched lk (sboot word or key) then accepts any boot.img and with it any rootfs root hash → **full persistent control** |
| seccfg set to `LKS_UNLOCK` | would switch the policy to "no verify" without touching the preloader, but a valid seccfg v4 needs a hash encrypted with the SoC hardware key [G] |

Caveats: a preloader mistake bricks both boot partitions (only BootROM/UART META recovery, F-2502); BootROM behaviour
for SBC-off chips is from MediaTek design, not seen in code. [G]

### 9.3 Q-001 leftovers

- **boot0 trailer 0x5d858–0x60b94** = the last 0x333c bytes of the **b9D0806 preloader** (`preloader_…emmc.bin`,
  0x60394 B; file 0x5d058–0x60394 byte-identical to boot0 0x5d858–0x60b94). b11/b17 preloaders are shorter (0x5d034 /
  0x5d058 B) and the updater overwrote boot0 without erasing, so the end of the older image remains. It is never
  loaded (GFH file length 0x5d058). b7's tail differs, so the unit had b9 installed before b11/b17. [C]
- **pi_img**: header magic 0xa5a5beef, version 1, a table of typed entries (IDs 0x12…, 0x14…, 0x22…, 0x24…) with
  values such as 2000/1500/600 and 50000/65000/60000/55000. Only `mcupm` names it: `[PICACHU]LUT date`,
  `picachu_pi_img_load fail`, `[PICACHU]DVCS LUT voltage_bits`, PTP/EEM strings → MediaTek **PICACHU** CPU
  voltage-calibration / DVFS look-up data for the CPU power manager. [L]
- **dpm**: three images `dpmpm` (0x7bb4 B), `dpmdm` (0x3a0 B), `dpmpt` (0x462af B); lk `app_load_dpm`,
  `load_DPM_image`, `SYS_DPM_XFILE`, `SYS_DPM_DATA`, `DPMPT_LENGTH`, DPM debug dumps (`DPM_DBG_LATCH_CH0`,
  `DPM_CFG1_CH0`) → DRAM-controller **power manager** firmware: program memory, data memory and a table/patch blob
  (pt meaning [G]), loaded by lk into reserved memory. [L]
