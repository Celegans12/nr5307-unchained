#!/bin/sh
# usage: lane.sh <lane-number>
G=$HOME/tools/ghidra_new/ghidra_12.2_PUBLIC/support/analyzeHeadless
R=${NR5307:?set NR5307 to the project directory}/firmware_fs/rootfs
OUT=${NR5307:?set NR5307 to the project directory}/decompiled/all
SC=${NR5307:?set NR5307 to the project directory}/artifacts/ghidra_scripts/scripts
Q=${NR5307:?set NR5307 to the project directory}/artifacts/ghidra_scripts/queues/lane$1.txt
P=$HOME/ghidra_projects/all_lane$1; mkdir -p $P
LOG=$OUT/_lane$1.log
while read -r f; do
  [ -z "$f" ] && continue
  name=$(basename "$f")
  if [ -s "$OUT/$name.c" ]; then echo "skip $f" >> $LOG; continue; fi
  echo "=== $(date +%T) $f" >> $LOG
  "$G" $P lane$1 -import "$R/$f" -overwrite -deleteProject -scriptPath "$SC" -postScript ExportDecomp.java "$OUT" -max-cpu 4 -analysisTimeoutPerFile 1800 2>&1 | grep -e "Exported" -e "ERROR" -e "Exception" | head -3 >> $LOG
done < "$Q"
echo "=== done $(date +%T)" >> $LOG
