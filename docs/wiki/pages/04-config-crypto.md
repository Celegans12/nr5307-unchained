# 04 — Config, backup and ROM-D encryption; supervisor password

Firmware V1.00(ACJG.1)NR53_b17D0430. Analysed offline from `decompiled\*.c` (Ghidra 12.2) and the shipped defaults
(`/etc/sysconfig.tar.gz`). Answers Q-005. **No key, passphrase, password or hash is reproduced on this page**; it
describes algorithms and where the key material lives. Function names are followed by their address in the binary.

## Summary

There are **three separate encryption layers**, with different keys:

| What | Where it appears | Cipher / KDF | Key material | Per device? |
|---|---|---|---|---|
| `_encrypt_` fields inside the config JSON (login passwords, TR-069 passwords) | `/xdata/zcfg_config.json`, defaults in `sysconfig.tar.gz`, inside backups and ROM-D | AES-256-CBC, `EVP_BytesToKey(SHA-1, fixed salt, 5 iterations)`, Base64 | 19-character constant built inside `zcmd` | **No — firmware-wide** |
| Secrets in the manufacturing record (MRD: master/root password, Wi-Fi keys, account passwords) | `/xnvfile/.xmrd`, fields prefixed `__encrypted__` | same as above | 27-character constant in `libzyenckey.so` (`initKey`) | **No — firmware-wide** |
| Whole-file config backup (GUI "Backup") and encrypted ROM-D | `/tmp/zcfg_config.encrypt` (download), `/xnvfile/romd` | `openssl enc -aes256` (AES-256-CBC), OpenSSL 3 defaults: `EVP_BytesToKey(SHA-256, random 8-byte salt, 1 iteration)`, `Salted__` header | passphrase = hex(SHA-256(serial ‖ MRD master password ‖ 16-char constant from `libzyenckey.so`)) | **Yes** (serial + MRD secret) |

None of the layers has a MAC or signature. All use CBC with PKCS#7 padding only.

## 1. `_encrypt_` field values (static key)

- Format: the string `_encrypt_` followed by Base64 of the ciphertext. [C]
- Encrypt: `encryptPassword` @ `0x128698` (zcmd) walks the login-group accounts and other password parameters
  (`Password`, `DefaultPassword`, `OldDefaultPassword`, `AuthPass`, `ConnectionRequestPassword`) and replaces any
  value not already starting with `_encrypt_` by `"_encrypt_" + aesEncryptCbc256(value, encryptKey)`. [C]
- Decrypt: `zcmdObjsMergeDfltParam` @ `0x123e88` strips the prefix and calls `aesDecryptCbc256`. [C]
- Key: the global `encryptKey` in zcmd is **assembled byte-by-byte across `zcmdInit1`…`zcmdInit6`**
  (`0x118fb4`, `0x119390`, `0x11a608`, `0x11a870`, `0x11b0d0`, `0x11b908`), 3–4 bytes per function, a light
  obfuscation against `strings`. Result: a 19-character ASCII constant, identical on every unit running this
  firmware. A second global (`passwd`) is assembled the same way in the same functions. [C]
- Cipher, in `aesEncryptCbc256` @ `0x12ec10` / `aesDecryptCbc256` @ `0x12ed6c` (zcmd) and the identical copies in
  libzyutil (`aes_init` @ `0x10fd94`, `aesEncryptCbc256` @ `0x1101c0`, `aesDecryptCbc256` @ `0x1102ec`): [C]
  - `EVP_BytesToKey(EVP_aes_256_cbc(), EVP_sha1(), salt, key, strlen(key), 5 iterations)` → 32-byte key + 16-byte IV.
  - Salt is a **constant 8 bytes** (two little-endian 32-bit integers, the same pair used in a widely copied
    OpenSSL example). Same key + same salt ⇒ **same IV for every value**, so equal passwords give equal ciphertext.
  - Plaintext includes the C string's terminating NUL (`strlen + 1`), then PKCS#7 padding; output Base64.
- **Validation:** using only the algorithm above and the key bytes read from the decompiled `zcmdInit*`
  functions, both `_encrypt_` values in the shipped defaults
  (`X_ZYXEL_LoginCfg.LogGp[0].Account[1].Password`, `LogGp[1].Account[0].Password`) decrypt with valid padding to
  printable strings that look like passwords (20 and 13 characters). Plaintexts not recorded.
  Script (prints metadata only): `artifacts\r2_crypto\dec_default.py`.

## 2. MRD secrets (static key)

- `zyUtilIGetMrdMasterPass` @ `0x109c48`, `__zyUtilIGetMrdWiFiPass` @ `0x109df4`,
  `__zyUtilIGetMrdAccountPass` @ `0x109fc0` (libzyutil) read the MRD via `zyUtilGetMrdInfo`; if a field starts with
  `__encrypted__` the rest is decrypted with `aesDecryptCbc256(…, initKey())`. The setters use
  `aesEncryptCbc256` with the same key. [C]
- `initKey` @ `0x1005fc` (`libzyenckey.so`) writes a 27-character ASCII constant. [C]
- Same KDF/salt as section 1. So anyone with a copy of `/xnvfile/.xmrd` and this firmware can recover the unit's
  factory admin/root and Wi-Fi passwords (see F-021). [C for the algorithm; not tested on a real MRD]

## 3. Config backups and ROM-D (per-device passphrase)

**Key derivation** — `zyUtilIGetConfigEncryptKey` @ `0x109bd8` → `FUN_00109a18` (libzyutil): [C]

1. `initConfigKey` @ `0x100648` (`libzyenckey.so`) → 16-character ASCII constant.
2. `zyUtilIGetSerialNumber` @ `0x1096bc` (serial from MRD) and `zyUtilIGetMrdMasterPass` (decrypted MRD master
   password, or empty string if absent).
3. `s = serial ‖ masterPass ‖ constant` (`snprintf "%s%s%s"`, max 255 bytes).
4. `getExpectedContext_SHA256` @ `0x1111a4` (built-in SHA-256; init constants confirmed in `FUN_001107fc`).
5. Passphrase = **uppercase hex of the first 31 bytes** of the digest (loop `< 0x1f`, 62 characters; the last
   digest byte is dropped — a quirk).

**Use** — `zcmdEncryptConfig` @ `0x127ef8` (zcmd) runs, via `zos_formsys`:
`openssl enc -e|-d -aes256 -pass pass:<passphrase> -in … -out …`. [C] The file names are lost in the decompile; the
callers copy to `/tmp/zcfg_config.encrypt` before decrypt and read `/tmp/zcfg_config.json` after, so the pair is
`/tmp/zcfg_config.json` ↔ `/tmp/zcfg_config.encrypt`. [likely]
- No `-md`, `-pbkdf2` or `-iter`: with the device's OpenSSL 3 (`libcrypto.so.3`) this means
  `EVP_BytesToKey(SHA-256, random 8-byte salt, 1 iteration)`, file header `Salted__` + salt. [C for flags; OpenSSL
  default behaviour is upstream documented]
- The passphrase also appears briefly on a shell command line (visible in `ps` while it runs). [C]

**Backup** — `zcmdReqConfBackup` @ `0x129f3c`: `zycfgfilter backup <user> /xdata/zcfg_config.json` (removes the
objects the logged-in user's level may not see) → `zcmdEncryptConfig(1)`. For a ROM-D backup the user is
`supervisor` and the source `/tmp/zcfg_romd.json`. zhttpd serves `/tmp/zcfg_config.encrypt` (`FUN_001164e8`,
"backup restore: config file name"). The `_encrypt_` fields inside stay encrypted with the static key. [C]

**Restore** — `CheckzcmdReqRestoreDefault` @ `0x12800c` copies the upload to `/tmp/zcfg_config.encrypt`, runs
`zcmdEncryptConfig(0)` and only checks that the result parses as JSON and contains `X_ZYXEL_LoginCfg`. [C]

**ROM-D** (`/xnvfile/romd`, the "custom default") — `zcmdReqRomdSave` @ `0x139dfc` copies the live config **in
plain JSON** to `/xnvfile/romd` (`zcmdReqRomdUpgrade` @ `0x139d6c`). At boot `zcmdDataModelInit` /
`zcmdRomdGet` @ `0x127df0` first try to parse it as JSON; only if that fails is it treated as an encrypted backup and
decrypted with the per-device passphrase. So ROM-D may be plain or encrypted, depending on how it was written. [C]

**Not crypto:** `checkSerialNumberMatch` @ `0x1583d4` (zcmd_rom_convert.c) only tests whether the serial's
year/week digits fall inside a range, to apply `rom_convert` rules to certain production batches. [C]

**Firmware images** are a separate scheme: `zcmdReqFirmwareUpgrade` @ `0x137d94` decrypts a part with
`openssl enc -d -aes256 -md sha256 -pass pass:$(first field of a file in the image)`, see page 06. [C]

## 4. Supervisor / root default password

`FUN_0012fa20` (libzcfg_be, `beConfigBoot` path) sets the supervisor default password: [C]

1. If the MRD holds a master password → use it (decrypted as in section 2).
2. Otherwise → `zcfgBeCommonGenKeyBySerialNumMethod3` @ `0x1b57c0`, which first asks
   `zcfgBeCommonIsApplyRandomSupervisorPasswordNewAlgorithm` @ `0x1b5780`. That calls
   `zcfgBeCommonIsSerailNumAfterYyWw(2100, 48)`, reading year digits at serial positions 1–2 (+2000) and week digits
   at 5–6. **No real serial can reach year 2100, so the "new algorithm" branch is effectively disabled** and
   `zcfgBeCommonGenKeyBySerialNumMethod2` @ `0x1b0ae8` runs.

**Method 2 (effective fallback):** input = serial number only.
`h1 = MD5(serial)` → hex text → `h2 = MD5(that text)` → hex text → take every third character (positions 0, 3, … 21)
→ an **8-character lowercase hex** password. The hex encoding has a quirk: a byte below 0x10 is written as its one
hex digit doubled (`0x0a` → `aa`) instead of `0a`. MD5 is `FUN_001abba8` (`EVP_md5`).

**Method 3 ("new", dormant):** also serial-only. Two MD5 rounds as above, ten characters taken (every third), then a
third MD5 of the serial gives a 16-bit seed; from it a pattern of upper / lower / digit classes is chosen (at least
one of each), and each character is mapped into that class while avoiding look-alikes (I, O, l, o, 0, 1) using the
alphabet string next to `zcfgBeCommonAccountPasswordToSN`. Result: 10 characters.

Consequence: on a unit whose MRD has no master password, the supervisor (and root, F-020) password is a public
function of the serial printed on the label. Whether this unit's MRD holds a master password was not checked
offline (read-only check on the device: does the MRD master field start with `__encrypted__`?).

## 5. Implications

- **`_encrypt_` values and MRD secrets: firmware-wide.** The keys are constants in `zcmd` / `libzyenckey.so`, the
  salt is fixed, the IV is derived from them. Anyone with the firmware can decrypt these fields from any NR5307
  config file or MRD dump, and identical passwords are visible as identical ciphertext. This is obfuscation, not
  protection.
- **Backup files: per device, not firmware-wide.** Decrypting a stranger's `.encrypt` backup needs that unit's serial
  *and* its MRD master password. Serial alone is enough only if the MRD has no master password (the passphrase
  then contains only serial + constant). Single-iteration `EVP_BytesToKey` makes guessing cheap if the master
  password is weak, but the 62-character passphrase itself is not guessable.
- A backup cannot be restored on another unit (different passphrase → garbage → "isn't Zyxel format").
- **No integrity protection** anywhere: CBC without MAC. Whoever knows the passphrase can edit a backup and the
  router accepts it if it is valid JSON with `X_ZYXEL_LoginCfg`; ROM-D is accepted as plain JSON.
- **What the owner can do:** with root they can read their own serial and MRD master password, compute their own
  backup passphrase, decrypt/edit/re-encrypt their backups with stock `openssl enc -aes256`, and decrypt the
  `_encrypt_` fields inside with the static-key scheme. Keep such decrypted files in `artifacts\` only.
