#!/bin/sh
G=$HOME/tools/ghidra_new/ghidra_12.2_PUBLIC/support/analyzeHeadless
R=${NR5307:?set NR5307 to the project directory}/firmware_fs/rootfs
OUT=${NR5307:?set NR5307 to the project directory}/decompiled
SC=$(dirname "$0")/scripts
P=$HOME/ghidra_projects/nr5307; mkdir -p $P
for f in bin/zcmd bin/zhttpd usr/bin/periodic_FOTA sbin/zyMultiboot lib/libzcfg_fe_dal.so lib/private/libzcfg_be.so lib/private/libzyenckey.so lib/libzyflash.so lib/libzyutil.so; do
  echo "=== $f $(date +%T)"
  "$G" $P nr5307 -import "$R/$f" -overwrite -scriptPath "$SC" -postScript ExportDecomp.java "$OUT" -max-cpu 12 2>&1 | grep -e "Exported" -e "ERROR" -e "Exception" | head -5
done
echo "=== done $(date +%T)"
