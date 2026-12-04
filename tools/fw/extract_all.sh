#!/bin/sh
cd ${NR5307:?set NR5307 to the project directory}/artifacts/fw_diff
which unsquashfs || echo "NO unsquashfs"
for d in b7D0528 b9D0806 b11D0326 b17D0430; do
  mkdir -p $d/parts && tar -xzf $d/payload.tar.gz -C $d/parts
  # rootfs to a Linux-side dir (symlinks/perms), then tar listing with hashes
  rm -rf ~/fwx/$d && mkdir -p ~/fwx/$d
  unsquashfs -d ~/fwx/$d/root $d/parts/root.squashfs >/dev/null 2>&1 && echo "$d rootfs: $(find ~/fwx/$d/root -type f | wc -l) files"
  (cd ~/fwx/$d/root && find . -type f -exec sha256sum {} + | sort -k2) > $d/rootfs_hashes.txt
  sha256sum $d/parts/* | sed "s#$d/parts/##" > $d/parts_sha256.txt
  cat $d/parts/vendor_info | tr -d '\r'
done
