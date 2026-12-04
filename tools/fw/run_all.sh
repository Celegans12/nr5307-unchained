#!/bin/sh
cd ${NR5307:?set NR5307 to the project directory}
for v in b7D0528:V100ACJG0NR53b7D0528 b9D0806:V100ACJG0NR53b9D0806 b11D0326:V100ACJG0NR53b11D0326; do
  n=${v%%:*}; f=${v#*:}
  python3 -I artifacts/fw_diff/decrypt.py firmware_images/$f.bin firmware_fs/rootfs/etc/pubKey.pem artifacts/fw_diff/$n | grep -e '"image' -e signature -e decrypt_rc -e payload_
done
for d in b7D0528 b9D0806 b11D0326 b17D0430; do
  echo "== $d"
  tar -tzvf artifacts/fw_diff/$d/payload.tar.gz | awk '{print $3, $6}'
done
