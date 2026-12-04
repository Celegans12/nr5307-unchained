# 06 — Firmware image format, upgrade path, FOTA and multiboot

Answers Q-007 (image/FOTA/multiboot formats) and most of Q-010 (downgrade). Findings F-601 … F-612.
Confidence: **[C]** confirmed in decompiled code / scripts / dump, **[L]** likely, **[G]** guess.
All work offline (decompiled code + rootfs + eMMC dump of 4 Dec 2026). No vendor image was available to test against:
the dump contains no Zyxel-header image (searched the full `mmcblk0_full.bin` for the header magic + length), because
the header is stripped before flashing.

Evidence files (`decompiled\`): `zcmd.c`, `periodic_FOTA.c`, `zyMultiboot.c`, `zhttpd.c`, `libzyutil.so.c`,
`chkinfo.c` (new, Ghidra 12.2; `main` was not recovered, strings only). Rootfs: `sbin/sysupgrade`,
`lib/upgrade/{platform,bootctrl,fwtool}.sh`, `etc/init.d/pubKey.sh`, `etc/rc3.d/S00zymtbtd.sh`, `usr/script/zyMultiboot.sh`.

---

## 1. Who calls what

```
Web GUI upload  ─┐  zhttpd: zcfgFeReqSend(0x13, file)  → zcmdCheckImage   (header checks only)
FOTA (cron/WAN) ─┤         zcfgFeReqSend(7, file)     → zcmdReqFirmwareUpgrade
TR-069 Download ─┤  (msg 0x15 / 0x21 also → zcmdReqFirmwareUpgrade, modes 2/3)
DHCP opt-43 prov.┘  zhttpd option43_upgrade_fw_proc → same two messages            [L, not traced further]
zyMultiboot (LAN, boot only) → own header check → dd/sysupgrade directly (bypasses zcmd)
```
`zcmd.c` dispatch ~6440–6465 (0x13 → `zcmdCheckImage`, 0x15/0x21 → `zcmdReqFirmwareUpgrade`), `zhttpd.c` 3729–3752,
`periodic_FOTA.c` 1197/1274. [C]

## 2. Zyxel image header (0x17c bytes) [C]

All multi-byte fields are **big-endian** (read through a `bswap32` helper, `FUN_001358b4`, `zcmd.c` 22039).
Field names are Zyxel's own, from the debug dump in `zcmdValidateImage` (`zcmd.c` 22949–23055).

| Off | Size | Name (from code) | Meaning / check |
|---|---|---|---|
| 0x000 | 4 | magic | must be `0x30524448` (bytes `30 52 44 48`, "0RDH" — TRX "HDR0" stored big-endian) |
| 0x004 | 4 | header_len | must be `0x17c`; also used as `dd bs=` when stripping the header |
| 0x008 | 4 | len | image length; **not checked**; rewritten to `dec_len+0x17c` after decryption |
| 0x00c | 4 | crc32 | payload checksum (see 2.1) |
| 0x010 | 32 | version | printed only |
| 0x030 | 32 | customerversion | printed only |
| 0x050 | 4 | kernel_len | printed only |
| 0x054 | 4 | ? | not printed |
| 0x058 | 4 | rootfs_len | printed only |
| 0x05c | 4 | romfile_len | printed only |
| 0x060 | 32 | Model | printed only (string) |
| 0x080 | 4 | decompAddr | printed only |
| **0x084** | 4 | **fw_encrypt** | `1` = signed + encrypted; anything else = plain, **no signature check** |
| **0x088** | 4 | **signed_key_len** | length of the base64 key blob in the trailer; `0` → default 0x15e (350) |
| 0x08c–0x103 | | ? | unused by the checks |
| 0x104 | 8 | chipId | printed only |
| 0x10c | 16 | boardId | printed only |
| **0x11c** | 4 | **modelId** | `memcmp` with the model ID in the MRD (`zyUtilIGetModelID`, MRD offset 0x7c). Multiboot expects nibbles `5,3,0,7` (= 0x5307) |
| 0x120 | 4 | ? | — |
| 0x124 | 4 | imageSequence | printed only |
| 0x128 | 32 | swVersionInt | if it starts with `RMA` or `MFG` → global `rma=1`; multiboot bypass string search (`YBW`) |
| 0x148 | 32 | swVersionExt | printed only |
| 0x168 | 4 | rootfsChksum | printed only, **not verified** |
| 0x16c | 4 | kernelChksum | printed only, **not verified** |
| 0x170 | 4 | ? | — |
| 0x174 | 4 | headerChksum | checksum of the 0x17c-byte header with this field zeroed |
| 0x178 | 4 | ? | — |
| 0x17c | … | payload | plain: gzip-tar for sysupgrade; signed: AES ciphertext + trailer |

### 2.1 Checksum algorithm [C]
`crc32buf` (`zcmd.c` 22553, Ghidra lost the loop body; checked in the raw ARM64 code at 0x13664c and the table at file
offset 0x5e4d8 of `bin/zcmd`): standard reflected CRC-32 table (poly 0xEDB88320), **init 0xFFFFFFFF, no final XOR**
(= bitwise NOT of the usual zlib CRC-32). Stored big-endian.
- headerChksum: over bytes 0x000–0x17b with 0x174 = 0.
- crc32: over `[0x17c, filesize)` for plain images, `[0x17c, filesize-0x200)` when fw_encrypt = 1 (`zcmd.c` 23019–23027).
  It covers the key blob but not the 512-byte signature. The CRC is keyless, so it only catches corruption.

### 2.2 What `zcmdValidateImage` rejects (returns −0xF) [C]
Wrong magic → wrong headerChksum → header_len ≠ 0x17c → wrong payload crc32 → modelId ≠ MRD model ID.
**Exception:** if the MRD model ID's first byte is 0x00 or 0xFF, the check is skipped ("Model ID is empty!!! Continue",
`zcmd.c` 23033). The stricter FWID parser `zyxelFWIDChecking` (`zcmd.c` 22761) exists but is never called;
the `CheckFWID/CheckModel_WhenFW_Upgrading` flags are only stored and reported (`zcmd.c` 24637–24680).

### 2.3 Trailer and signature (only when fw_encrypt = 1) [C]

```
0x000 ─ header (0x17c)
0x17c ─ AES ciphertext  ("openssl enc" format)        len = N − 0x37c − key_len
N−0x200−key_len ─ base64 key blob (key_len bytes, default 350)
N−0x200 ─ RSA-4096 signature (512 bytes)
```
`validateDigitalSign` (`zcmd.c` 22394–22455):
`tail -c 512 img > /data/sign.bin`, `head -c -512 img > /data/tmpras.bin`,
`openssl dgst -sha512 -verify /data/pubKey.pem -signature sign.bin tmpras.bin`, success if output contains "OK".
The signature covers **header + ciphertext + key blob**, so the 0x84 flag of a signed image cannot be changed without
breaking it. `/data/pubKey.pem` is a symlink to `/rom/etc/pubKey.pem` (made at boot by `etc/init.d/pubKey.sh`;
4096-bit). The `/usr/.cert/{fw,fota,ext,misc}.pem` keychain (checked at boot by `ckc -i`) is a **different** set of
keys; nothing in the rootfs uses `ckc -s` to check data, so those keys look unused in this build [L].

### 2.4 Decryption: RSA-"signed" AES passphrase [C]
`zcmdReqFirmwareUpgrade` (`zcmd.c` 24218–24540), all files in `/data/`:
1. ciphertext → `FwImg`; key blob → second file; `openssl base64 -d` → `signedRdmKey`.
2. `openssl rsautl -verify -pubin -inkey pubKey.pem -in signedRdmKey -out unsigRdmKey` — the passphrase is
   encrypted with Zyxel's **private** key and recovered with the **public** key in the rootfs.
3. `n` = number of characters in `unsigRdmKey` that equal any of `M`,`S`,`T`,`C`; `getSubString(text, len, 64, 2, n)`
   (`zcmd.c` 22112) skips `n` characters (wrapping around), copies 64, skips `n`, copies 64 → `unsigPartRdmKey`.
4. `openssl enc -d -aes256 -md sha256 -in FwImg -out deFwImg -pass pass:<first word of unsigPartRdmKey>`
   (AES-256-CBC with an OpenSSL `Salted__` header, key from EVP_BytesToKey/SHA-256).
5. A new header is written: crc32 and len recomputed for the plain payload, headerChksum fixed; header + plain
   payload replace the original file.

Result: the encryption only hides the image from people without the rootfs. Anyone holding `pubKey.pem` (it ships in
every image) can decrypt every encrypted NR5307 image. [C] The same scheme is used for ROM-D/config
(`genPartRadKey`, `zcmd.c` ~22287, see page 04) and by `chkinfo` (2.6).

### 2.5 Flashing: sysupgrade, partitions, A/B switch [C]
After the checks (`zcmd.c` 24560–24606): `zyledctl FW_UPGRADE`, then `dd bs=<header_len> skip=1 if=img of=/tmp/sysupgrade.bin`,
remove the `/xdata` TR-098/TR-181 map JSONs (or wipe `/xlog`, `/xdata` and restore defaults if `/tmp/tagRestoreDefaultFlag`
exists), then `killall dropbear uhttpd; sleep 1; /sbin/sysupgrade /tmp/sysupgrade.bin` (config kept).

`/tmp/sysupgrade.bin` must be a **gzip tar** (`platform_check_image`: magic `1f8b`) containing a `vendor_info` member
(`sysupgrade` ~325). The Quectel project-name / RF-set comparison against `vendor_info` is inside `if false; then`, so it
is off. `fwtool`/`ucert` checks pass because `/usr/bin/ucert` is missing and metadata is optional.

`do_upgrade_ab` (`bootctrl.sh`) writes each tar member to the **inactive** slot, with md5 read-back:

| tar member | partition | tar member | partition |
|---|---|---|---|
| `preloader_*.bin` | mmcblk0boot0/1 at +2048 (header copied from the other boot area) | `lk*.img` | `lk_a/b` |
| `MCF_OTA_1/2.img` | `mcf1/2_a/b` | `tee*.img` | `tee_a/b` |
| `modem*.img` | `md1img_a/b` | `boot*.img` | `boot_a/b` |
| `dsp*.bin` | `md1dsp_a/b` | `*.squashfs` | `rootfs_a/b` |
| `spmfw*`, `pi_img*`, `dpm*`, `medmcu*`, `sspm*`, `mcupm*` | matching `_a/_b` | `connsys_gnss*.img` | `connsys_gnss_a/b` |

Partitions not in the tar are cloned from the active slot (`clone_non_update_images`). Then `change_slot_info`
writes the boot-control block in `misc` at byte 2048: magic `BCAB` at +4, per slot priority/tries/success/update-type
at +12…+15 (A) and +17…+20 (B); new slot gets priority 0x0f, the old one 0x0e; `boot_para` is cleared.
Dump state: A = `0e 00 01 01`, B = `0f 00 01 01` → **B active**, matching `bootslot=b` on the kernel command line.
So one Zyxel image can rewrite **preloader, LK, TEE, kernel and rootfs**. The rootfs is dm-verity mounted with the root hash
on the kernel command line (`partition_map.txt`), so rootfs and boot image must match each other; whether LK/preloader
enforce signatures on boot/LK/TEE (MTK secure boot) is a page-01 question.

### 2.6 `chkinfo` [L, strings only]
`/usr/bin/chkinfo enc_file` (shipped in the `periodic_FOTA` package, no caller in the rootfs) checks a Zyxel header on
an "info" file (magic, header checksum, size 0x17c, image checksum) and, if encrypted, uses the same base64 → `rsautl -verify`
with an `/etc/` key → AES-256 chain to write `deInfoImg`. It looks like groundwork for an encrypted FOTA info file; the
current FOTA client does not call it.

## 3. Anti-rollback / downgrade (Q-010)

- `zyxelCheckFwVer` (`zcmd.c` 23057) is a stub: `return 0`. The caller's `== -0xF` branch (`zcmd.c` 24199) can never
  be taken. `zcmdUpdateImageHeader` is also a stub. [C]
- No other check compares versions: `zcmdValidateImage` only prints the version strings; sysupgrade's vendor_info
  check is disabled; `fwtool` is optional. [C]
- FOTA compares the current external version with `ExFWVersion` using `strcmp` (equal → "UP TO DATE"); any **different**
  version counts as new, so an older one would be offered too. [C]
- **Would b7/b9/b11 be accepted?** At the Linux level yes, if the image has the right magic/CRCs and model ID and, when
  fw_encrypt = 1, a signature that verifies with the same `pubKey.pem` (likely, Odido builds of the same model) [L].
  An unsigned old image (flag 0) needs no signature at all [C]. What remains unknown is the **boot chain**: if MTK
  secure boot with anti-rollback version counters (seccfg/efuse) is enforced, an old LK/TEE/boot could fail to boot.
  A/B means a failed boot would probably fall back to the old slot after the retry counter runs out [G].

## 4. FOTA protocol (`periodic_FOTA`, `FUN_00102434`) [C unless marked]

**Request** (`periodic_FOTA.c` 837–1120), sent with libcurl, `CURLOPT_SSL_VERIFYPEER = 0` (line 487):
```
https://secfota.zyxel.com/5g/auth_code=<IMEI>&status=<n>&version=<ver>&date=<YYYYMMDD>&fwid=<FWID>
```
(no `?` — the strings are joined as built). Result saved to `/tmp/ZYX.meta`; HTTP 204 = no update; anything outside 200–299 = error.
- `auth_code`: the modem **IMEI** in plain text, read from the cellular data-model object (`"IMEI"` key, object 0xb420);
  no hash or secret. Anyone who knows an IMEI can ask for that unit's firmware info.
- `fwid` / `version`: `InternalSoftwareVersion` split on `. ( ) _`; token 2 → `fwid` (e.g. `ACJG`), tokens 3–5 joined →
  `version` [L for the example].
- `status`: FOTA status field (object 0x283c8, +0x1130), default 10. `date`: local date.

**Meta file** (parsed with `strtok` on `{}":,[]`, not a JSON parser):

| Key | Use |
|---|---|
| `meta_file` → `imgurl\`, `version\` | escaped JSON inside JSON: S3 object URL and the version string (`FUN_00101de4`) |
| `Expires`, `Credential`, `Date`, `Signature` | AWS SigV4 presigned-URL parts |
| `FWSize`, `Description` | informational |
| `ExFWVersion` | compared with the current external version (`strcmp`) |
| `ForceUpgrade` | list of FWIDs, each ending in `;`; read only if the auto-upgrade flag is on |

**The meta "Signature" is not a firmware signature.** It is the `X-Amz-Signature` used to build
`<imgurl>?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=…&X-Amz-Credential=…&X-Amz-SignedHeaders=host&X-Amz-Date=…&X-Amz-Signature=…`
(line 1163). The device never checks it; it only lets S3 authorise the download. The meta file itself is unsigned.

**Install** only when: auto-upgrade flag set (object 0x282b0, byte +0x14), run in mode 1 [L], and `ForceUpgrade`
contains `<FWID>;`. Then: download → `/tmp/firmwareImg.zip` → `unzip` → `/tmp/firmwareImg.bin` → msg 0x13 (header check)
→ msg 7 (`zcmdReqFirmwareUpgrade`). Otherwise only `FWUpdateNotify` is set for the GUI. The web "Online Firmware Upgrade"
download in zhttpd (`FUN_0011084c`, `zhttpd.c` ~1540–1660) also sets `SSL_VERIFYPEER = 0` (line 1603).

**Consequence [L]:** TLS is not verified, the meta file is unsigned, and signature checking depends on the image's own
0x84 flag. So anyone who can intercept the router's WAN traffic to `secfota.zyxel.com` can push an **unsigned** image (flag 0)
when auto-upgrade is on. It is off on this unit (F-050/F-051).

## 5. zyMultiboot protocol (`sbin/zyMultiboot`, `zyMultiboot.c`) [C]

- Started by `S00zymtbtd.sh` at boot: sets `eth1` (fallback `eth0`) to **10.10.10.254**, runs
  `zyMultiboot <iface>`, then sets the interface back to 0.0.0.0. If no packet arrives within **10 s** (argv[2] can override it)
  it exits and boot continues. Once packets arrive it stays in a receive loop. A flag file `/xnvfile/.upgraded_halt` makes the next
  boot halt with "please reboot" after a multiboot upgrade.
- Socket: UDP, bound to `0.0.0.0:5631` (0x15ff), joined to multicast group **225.0.0.0**; any LAN sender is accepted.
- Packet (header 0x1e bytes, then ≤ 1024 data bytes), big-endian:

| Off | Size | Field |
|---|---|---|
| 0x00 | 3 | `"zyx"` signature |
| 0x04 | 2 | checksum: byte sum of the data, folded (`s + (s>>16)`, low 16 bits) |
| 0x06 | 4 | packet ID (block number, data offset = ID × 1024) |
| 0x0a | 4 | data length (≤ 0x400; only the last block may be shorter) |
| 0x0e | 4 | total file length |
| 0x14 | 2 | flags: high byte = file type (0x02 rom/config, 0x04 ras = firmware, 0x08 rom-d, 0x80 clear/setup); low byte = set of file types expected |
| 0x16 | 2 | stored, meaning unknown |
| 0x18 | 1 | option/debug bits: bit0 debug, bit1 clean user config (`rm /xdata/*.json*`), bit2 clean ROM-D (`rm /xnvfile/romd`) [L: which bit maps to which clean function was inferred] |
| 0x1e | ≤1024 | data |

  Type table names: bootloader, rom/config, ras, rom-d, modem(lte/nr), ras-2, persist, clear/setup (only 2/4/8/0x80 are mapped).
- When all expected files are complete: **ras** → header check `FUN_00102180` (magic, header CRC, payload CRC, modelId = 0x5307
  or `YBW` in swVersionInt as bypass); **fw_encrypt = 1 is refused** ("Multiboot doesn't support encrypted firmware");
  then `dd` the header off, `touch /xnvfile/.upgraded_halt`, `sysupgrade /tmp/sysupgrade.bin`.
  **rom/config** → restored as user config (`/xdata/zcfg_config.json`); **rom-d** → replaces `/xnvfile/romd`.
- **Authentication: none.** No signature, no key, no challenge; the only checks are the 16-bit sum and the CRC-32 header
  checks. Multiboot can only install **unsigned** images. Anyone on the LAN cable during the 10-s boot window can
  replace firmware, config or ROM-D.

## 6. Open ends
- MTK secure boot / anti-rollback in preloader/LK (seccfg, efuse) → page 01 (Q-010 boot-chain part).
- Exact meaning of header words 0x054, 0x120, 0x170, 0x178 and of multiboot 0x16.
- `periodic_FOTA` and `chkinfo` `main` were not recovered by Ghidra (entry points to a label), so the "mode 1" argument is unconfirmed.
- Who sends the DHCP option-43 provisioning messages to zhttpd.
