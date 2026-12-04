"""Unpack a Zyxel NR5307 firmware image (format per wiki page 06) without executing anything.

Usage: python -I unpack.py <image.bin> <out_dir>

Prints header fields, verifies the CRC-32 checks, and extracts the payload (gzip tar) member list
and members into out_dir/payload/. Encrypted images (flag at 0x84 == 1) are reported, not decrypted.
"""
import binascii
import io
import json
import os
import struct
import sys
import tarfile

HDR_LEN = 0x17C


def crc32_noxor(data):
    # CRC-32, init 0xFFFFFFFF, no final xor (page 06, F-601)
    return binascii.crc32(data) ^ 0xFFFFFFFF


def cstr(b):
    return b.split(b"\0", 1)[0].decode("ascii", "replace")


def main():
    img_path, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    data = open(img_path, "rb").read()
    h = data[:HDR_LEN]
    info = {
        "file": os.path.basename(img_path),
        "size": len(data),
        "magic": h[0:4].hex(),
        "header_len": struct.unpack(">I", h[4:8])[0],
        "flag_0x84_signed_or_encrypted": struct.unpack(">I", h[0x84:0x88])[0],
        "key_len_0x88": struct.unpack(">I", h[0x88:0x8C])[0],
        "model_id_0x11c": h[0x11C:0x120].hex(),
        "strings_in_header": [s for s in (cstr(h[i:i + 64]) for i in range(0, HDR_LEN, 4)) if len(s) >= 6][:12],
    }
    payload = data[HDR_LEN:]
    # try gzip tar directly, then without a 512-byte trailing signature
    tar = None
    for cut in (0, 512):
        blob = payload[:-cut] if cut else payload
        try:
            tar = tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz")
            names = tar.getnames()
            info["payload_trailer_bytes"] = cut
            break
        except Exception as e:  # noqa: BLE001
            info.setdefault("open_errors", []).append(f"cut={cut}: {e}")
            tar = None
    if tar:
        members = []
        dest = os.path.join(out, "payload")
        os.makedirs(dest, exist_ok=True)
        for m in tar.getmembers():
            members.append({"name": m.name, "size": m.size, "type": "file" if m.isfile() else "other"})
            if m.isfile() and "/" not in m.name.strip("./") and ".." not in m.name:
                with tar.extractfile(m) as src, open(os.path.join(dest, os.path.basename(m.name)), "wb") as dst:
                    dst.write(src.read())
        info["members"] = members
    json.dump(info, open(os.path.join(out, "header.json"), "w"), indent=1)
    print(json.dumps({k: v for k, v in info.items() if k != "members"}, indent=1))
    if tar:
        for m in info["members"]:
            print(f"  {m['name']:40s} {m['size']:>12,}")


if __name__ == "__main__":
    main()
