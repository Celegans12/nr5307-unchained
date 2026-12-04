"""Decrypt a signed/encrypted Zyxel NR5307 firmware image (scheme per wiki page 06, zcmdReqFirmwareUpgrade).

Usage (in WSL, needs openssl): python3 -I decrypt.py <image.bin> <pubKey.pem> <out_dir>

Steps: verify RSA-4096/SHA-512 signature over everything except the last 512 bytes; take the base64 key blob
before the signature; RSA-"verify" it with the public key to recover the passphrase text; apply getSubString
(skip n, copy 64, twice; n = count of M/S/T/C); AES-256-CBC (openssl enc, -md sha256) decrypt the ciphertext.
The passphrase is never printed. Writes out_dir/payload.tar.gz and out_dir/decrypt.json.
"""
import base64
import json
import os
import struct
import subprocess
import sys

HDR = 0x17C
SIG = 0x200


def get_sub_string(text, length, chunk, count, skip):
    out, i, left, skip_left = [], 0, chunk, skip
    while count > 0:
        if length and i >= length:
            i = i % length
        if skip_left < 1:
            if left < 1:
                count -= 1
                left, skip_left = chunk, skip
            else:
                out.append(text[i])
                i += 1
                left -= 1
        else:
            i += 1
            skip_left -= 1
    return "".join(out)


def main():
    img, pub, out = sys.argv[1:4]
    os.makedirs(out, exist_ok=True)
    data = open(img, "rb").read()
    n = len(data)
    key_len = struct.unpack(">I", data[0x88:0x8C])[0] or 0x15E
    res = {"image": os.path.basename(img), "size": n, "key_len": key_len}

    open(os.path.join(out, "signed_part.bin"), "wb").write(data[:-SIG])
    open(os.path.join(out, "sign.bin"), "wb").write(data[-SIG:])
    v = subprocess.run(["openssl", "dgst", "-sha512", "-verify", pub, "-signature",
                        os.path.join(out, "sign.bin"), os.path.join(out, "signed_part.bin")],
                       capture_output=True, text=True)
    res["signature"] = (v.stdout + v.stderr).strip()
    os.remove(os.path.join(out, "signed_part.bin"))

    blob = data[n - SIG - key_len:n - SIG]
    signed_key = base64.b64decode(b"".join(blob.split()))
    sk_path = os.path.join(out, "signedRdmKey.bin")
    open(sk_path, "wb").write(signed_key)
    r = subprocess.run(["openssl", "pkeyutl", "-verifyrecover", "-pubin", "-inkey", pub, "-in", sk_path],
                       capture_output=True)
    os.remove(sk_path)
    if r.returncode != 0:
        res["error"] = "rsa recover failed: " + r.stderr.decode(errors="replace")[:200]
        json.dump(res, open(os.path.join(out, "decrypt.json"), "w"), indent=1)
        print(json.dumps(res, indent=1))
        return
    text = r.stdout.decode("latin-1")
    nmatch = sum(text.count(c) for c in "MSTC")
    part = get_sub_string(text, len(text), 64, 2, nmatch)
    passphrase = part.split()[0] if part.split() else part
    res["recovered_text_len"] = len(text)
    res["passphrase_len"] = len(passphrase)

    ct_path = os.path.join(out, "ciphertext.bin")
    open(ct_path, "wb").write(data[HDR:n - SIG - key_len])
    pt_path = os.path.join(out, "payload.tar.gz")
    d = subprocess.run(["openssl", "enc", "-d", "-aes256", "-md", "sha256", "-in", ct_path, "-out", pt_path,
                        "-pass", "stdin"], input=(passphrase + "\n").encode(), capture_output=True)
    os.remove(ct_path)
    res["decrypt_rc"] = d.returncode
    res["decrypt_err"] = d.stderr.decode(errors="replace")[:200]
    if d.returncode == 0:
        res["payload_size"] = os.path.getsize(pt_path)
        res["payload_magic"] = open(pt_path, "rb").read(2).hex()
    json.dump(res, open(os.path.join(out, "decrypt.json"), "w"), indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
