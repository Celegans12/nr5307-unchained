# 25 — Hardening and tweaks: meta_tst trigger, DNS logging, history cleanup, Wi-Fi 7 plan

Firmware V1.00(ACJG.1)NR53_b17D0430. **Static analysis only (4 Dec 2026); nothing here has been run on the device.**
Answers Q-017 (remaining part), Q-016 and gives the Q-014 test plan. Findings F-3301 … F-3312.
Sources: `decompiled/all/meta_tst.c`, `atcid.c`, `atci_service.c`, `libql_atcmd.so.c`; `decompiled/libzcfg_be.so.c`,
`libzywl_001_qtl.so.c`; `firmware_fs/rootfs` and `firmware_fs/runtime/etc`; xlog archives in `artifacts/r2_data`.

Every command below is meant for the owner's root SSH session. Record each change with its undo in
`../../BASELINE_before_root.md` before running it (wiki rule).

---

## 1. meta_tst "calibration" trigger — verdict: not reachable from the LAN (Q-017)

**How meta_tst listens (confirmed).** In normal boot meta_tst is a *client* of atcid's Unix socket
`/dev/adb_atci_socket` (`FUN_004046fc` → `FUN_0040f258(.., "adb_atci_socket", ..)`). Its reader
`FUN_0040f6a8` (meta_tst 0x40f6a8) loops on `read(fd, buf, 0x100)` and, if `strstr(buf, "calibration")` hits,
calls `FUN_004059f4` (→ `FUN_00403d3c`, "meta_tst normal mode init") and `FUN_00405ec0` (→ `FUN_0040524c`,
create all modem threads). So the trigger is *bytes that atcid writes to meta_tst's connection*.

**What atcid writes to that connection (confirmed).**
- atcid listens on `/dev/adb_atci_socket` (atcid 0x4033b0, `FUN_00405444` "adb_socket_accept") and keeps **one**
  client fd at `+0x1cc`. In the main loop (`FUN_00407a90`) a new connection on that listener *closes* the previous
  client (`close(+0x1cc)` then accept), the same way a new TCP client replaces the old one at `+0x1d8`.
- Every input line sets the global "current device" (`+0x1a08`) to the source it came from (store at
  LAB_00408530; device 2 = adb socket, device 5 = TCP 17171).
- All replies go through `writeDataToSerialByDataType` (`FUN_00406338`), which picks the fd **from the current
  device only**: 2 → `+0x1cc`, 5 → `+0x1d8`, others → `+0x1c0[n]`. There is no broadcast path.
- No string `calibration` exists in atcid, atci_service or libql_atcmd (only meta_tst, mnld and kernel modules).
  atci_service talks only to atcid over its own socket `/dev/atci-service`.

So a LAN client on TCP 17171 can only ever receive its own replies; atcid writes to meta_tst's fd only replies to
lines that meta_tst itself sent, and meta_tst sends nothing in normal mode before the trigger. **The calibration
trigger cannot be delivered through atcid TCP 17171 or atci_service.** (A local root process could connect to
`/dev/adb_atci_socket`, but that only kicks meta_tst off the slot; it still cannot write into meta_tst's
connection. Root does not need this path anyway.)

**Other switches checked.**
- `AT+QBOOTMODE="download"` (`quectel_at_bootmode_hdlr`, libql_atcmd 0x10ca94) → `download_routine` →
  `reboot(…, "download")`: reboots into the **flash-download** mode used over USB, not META. It is an
  unauthenticated LAN reboot (DoS), not a factory-mode entry. — confirmed
- META *boot* is selected only from `/proc/device-tree/chosen/atag,boot` (meta_tst `FUN_00403a50`, atcid start),
  i.e. by the preloader during a USB handshake. No AT command writes it. — confirmed (no writer found)
- `AT+EMETACFG=0/1` is the *modem* META switch that meta_tst itself sends (`FUN_004046fc`). atcid forwards modem
  commands unfiltered (F-1202), so a LAN client could probably send it directly. That changes the modem's mode
  (likely: cellular data stops), it does **not** start meta_tst's factory mode. Whether the setting survives a
  reboot is unknown. — guess; **do not test**.

**What factory mode would allow, and reversibility.** After the trigger meta_tst starts the META protocol handler
(normal-mode init, modem threads, `AT+EMETACFG=1` through `notifyModemDoRFByATCI` `FUN_00404984`), served on USB
ACM (`/dev/ttyGS0`, `f_acm/port_index`) or on a TCP listener `FUN_0040bbc8` whose address and enable flag come
from meta_tst's runtime context (`+0x100`, `+0x108`; values not resolved). The META protocol covers NVRAM
read/write/backup/restore (IMEI lives in NVRAM, F-113), proinfo write and modem RF calibration. The mode itself is
RAM state (gone after a reboot, and the modem can be put back with `AT+EMETACFG=0`). **NVRAM or IMEI writes made
while in it are persistent** and can only be undone from a backup.

---

## 2. DNS query logging off (Q-016)

### How it works today (confirmed)
| Step | Evidence |
|---|---|
| dnsmasq is started as `dnsmasq -u root -q --conf-file=/etc/dnsmasq.conf`. **`-q` = `--log-queries` is hard-coded in the script**; it is not generated from zcfg | `/etc/init.d/dnsmasq.sh` `start()` |
| zcfg only touches DHCP/RA logging: `dnsmasq.sh enable-/disable-dhcp-log …` edits `/var/dnsmasq/conf.d/logquit.conf` (`quiet-dhcp`, `quiet-dhcp6`, `quiet-ra`). No zcfg parameter controls `-q` | `libzcfg_be.so.c` lines 65562/65664, `logchk()` |
| Restarts always go through the same script: zcfg (`dnsmasq.sh restart/reload`), and the watchdog `/etc/dnsmasq_monitor.sh` (`dnsmasq.sh restart` when dnsmasq dies) | libzcfg_be line 22940, runtime `/etc/dnsmasq_monitor.sh` |
| syslog-ng, generated by `beLogSetup` (libzcfg_be ~65380), **always** writes everything to `/var/log/all.log` (`d_all_log`, only `hosl_nas_convert_cell_info` filtered out). The query lines (`dnsmasq[pid]: query[A] <name> from <client>`, `forwarded …`, `reply …`) land there | `beLogSetup`; 611 query lines in one archived hour |
| Cron line `50 */1 * * * /usr/bin/logbackup.sh periodic` from `/etc/crontab.x/logbackup`; `logbackup.sh` tars every `/var/log/*.log` into `/xlog/log.<index>.<time>.tar.gz`, then empties them (except `syslog.log`, `security.log`), prunes above 51,200 KB | `crond.sh` concatenates `/etc/crontab.x/*` into `/etc/crontab` (busybox crond, `-c /var/spool/cron/crontabs`, `root` → `/etc/crontab`) |
| zcfg rebuilds the crontab: changing the periodic-FOTA setting writes `/etc/crontab.x/periodic_FOTA` and runs `crond.sh restart`, which **re-concatenates `/etc/crontab.x/*`** | libzcfg_be lines 98223/98275/98456 |

`/etc` is a tmpfs copied from the read-only image at every boot (F-005), so script edits are possible but last only
until the next reboot. That is why the change goes into the boot hook.

### Change (persistent through `/xdata/startup.sh`, reversible)
Create `/xdata/privacy.sh`:
```sh
cat > /xdata/privacy.sh <<'EOF'
#!/bin/sh
# Owner tweak: no DNS query log, no hourly copy of RAM logs to /xlog. Undo: see wiki page 25.
[ -f /xdata/privacy.disable ] && exit 0
n=0; while ! pgrep dnsmasq >/dev/null && [ $n -lt 60 ]; do sleep 5; n=$((n+1)); done
# (a) DNS query logging off: drop -q from the start line, restart dnsmasq once
if grep -q ' -q --conf-file' /etc/init.d/dnsmasq.sh; then
  sed -i 's/ -q --conf-file/ --conf-file/' /etc/init.d/dnsmasq.sh
  /etc/init.d/dnsmasq.sh restart
fi
sed -i '/dnsmasq\[[0-9]*\]: \(query\|forwarded\|reply\|cached\)/d' /var/log/all.log
# (b) hourly flash archiving off (also survives a zcfg "crond.sh restart")
rm -f /etc/crontab.x/logbackup
sed -i '/logbackup\.sh/d' /etc/crontab
echo root >> /var/spool/cron/crontabs/cron.update   # busybox crond re-reads root's table
echo "$(date) privacy.sh applied" >> /tmp/startup.log
EOF
chmod 755 /xdata/privacy.sh
grep -q privacy.sh /xdata/startup.sh || echo '/xdata/privacy.sh >/dev/null 2>&1 &' >> /xdata/startup.sh
/xdata/privacy.sh            # apply now without reboot
```
Check: `ps w | grep '[d]nsmasq'` (no `-q`), `grep logbackup /etc/crontab` (empty), after one hour
`ls -t /xlog | head -3` (no new `log.*.tar.gz`), `grep -c 'query\[' /var/log/all.log` stays 0.

Notes:
- dnsmasq restart = 1–2 s without DNS/DHCP for LAN clients. If the watchdog restarts dnsmasq at the same moment, the
  second instance cannot bind port 53 and exits; harmless.
- Without logbackup the RAM logs are still capped by `logrotate` every 5 min (2,500 KB × 3 per file,
  `/etc/logrotate.d/sys_logrotate.conf`), so `/var` does not fill up.
- What still reaches flash: `/xlog/NVLOG/system.log` (WAN IPs, attach events via `nvlog.sh`/zcfg),
  `/xlog/pwrmonitor.txt` every 5 min (written by `/sbin/rt6056_test.sh` from `crontab.x/pwrmonitor`; the
  `pwrmonitor_guishow` binary only reads `tail -576` of it for the GUI — correction to page 02). To stop the power log
  as well, add `rm -f /etc/crontab.x/pwrmonitor; sed -i '/rt6056_test/d' /etc/crontab` to the script (the GUI power
  graph then stops updating).
- Hostapd/Wi-Fi association lines and DHCP leases still go to RAM logs (gone at reboot) — not archived any more.

### Undo
```sh
touch /xdata/privacy.disable           # or: sed -i '/privacy.sh/d' /xdata/startup.sh; rm /xdata/privacy.sh
reboot                                 # /etc is rebuilt from the image: -q and the logbackup cron line return
```
Without reboot: `sed -i 's/ --conf-file/ -q --conf-file/' /etc/init.d/dnsmasq.sh; /etc/init.d/dnsmasq.sh restart;
echo '50 */1 * * * /usr/bin/logbackup.sh periodic' > /etc/crontab.x/logbackup; /etc/init.d/crond.sh restart`.

---

## 3. Deleting the previous user's history

What is there (page 02): 118 hourly archives (DNS queries, cm.log, hostapd.log …), `NVLOG/system.log` (since
Apr 2025: attach events, WAN/CGNAT IPs, both users), `pwrmonitor.txt` (power-on history since Apr 2025),
`system.log`, and `config.cfg` (hour counter). Optional extras: `/xdata/ztr69_waninfo.dat` (last WAN IP reported to
the ACS) and `/xdata/ztr69_status.dat` (ACS URL with the subscriber `rid=`; deleting it makes ztr69 send BOOTSTRAP
again if TR-069 is ever re-enabled — leave it unless TR-069 stays off).

A copy already exists offline in `artifacts/r2_data` (research evidence). Run **after** section 2, otherwise the next
hh:50 job writes a new archive:
```sh
cd /xlog || exit 1
zap() { s=$(wc -c < "$1"); dd if=/dev/zero of="$1" bs=4096 count=$(( (s+4095)/4096 )) conv=notrunc 2>/dev/null; }
for f in log.*.tar.gz; do [ -f "$f" ] && zap "$f" && rm -f "$f"; done
for f in NVLOG/system.log pwrmonitor.txt system.log; do [ -f "$f" ] && zap "$f" && : > "$f"; done
echo "index,0000 " > config.cfg        # optional: resets the "hours powered on" counter (cosmetic)
: > /var/log/all.log; sync
```
- Overwriting with zeros before deleting stops the old text being read back from a raw ext4 image. It is best effort:
  the eMMC controller may keep old pages internally, and busybox has no `shred`/`fstrim`.
- Undo: none (deliberately destructive). The files are recreated automatically (`nvlog.sh` recreates `NVLOG/` and
  `config.cfg`; `rt6056_test.sh` appends to a new `pwrmonitor.txt`).
- Do not touch `/xnvfile`, `/xdata/zcfg_*` or `/xdata/startup*.sh`.

---

## 4. Wi-Fi 7 (11be) plan (Q-014) — not executed

### Key facts
- **The laptop cannot use Wi-Fi 7.** Its adapter is a *Killer Wi-Fi 6E AX1675x (Intel AX210-class)*; Windows lists
  radio types up to 802.11ax only (`netsh wlan show drivers`, 4 Dec 2026). Enabling 11be/MLO will not change its
  speed; the only effect on it is risk (new EHT/ML elements in beacons, reload outages). A Wi-Fi 7 client is needed
  to measure any gain.
- **Zyxel's own reload code already knows 11be (new, confirmed).** `zyqtl_reload_wlan_by_hostapd`
  (libzywl 0x117518) maps radio code 0x12 → `iwpriv <if> set phymode 23` ("IEEE 802.11be", 5 GHz) and 0x13 →
  phymode 22 (2.4 GHz), and checks with `iwconfig <if> | grep "IEEE 802.11be"`. Only the .dat generator
  (`zyqtl_set_wifi_phymode`) and zywifid's standards parser lack it (F-803/F-804).
- **zywifid rewrites the whole .dat files** (key set differs from the image template) and then reloads each band:
  `hostapd_cli -p /var/run/hostapd -i global raw REMOVE <if>` → `ifconfig <if> down` → write
  `/var/run/hostapd/hostapd-<if>.conf` → `raw ADD bss_config=<if>:/var/run/hostapd/hostapd-<if>.conf` → per-BSS
  `iwpriv … set phymode` (`zyqtl_reload_wlan_by_hostapd` 0x117518, `zyqtl_hostapd_add_intf` 0x117310, same pattern as the
  factory leftover `/xdata/manual_hostapd.sh`).
- **MLO on MediaTek is driver-side**: MediaTek's own generator `/lib/wifi/mtkdat.lua` turns a uci `mld` section into
  `MldGroup=<n>` (+ `EHT_ApEmlsr_mr`) on the linked BSSes; `/lib/wifi/hostapd.lua` only adds `ieee80211be=1`. The SDK
  sample `mt7990.b0.dat` has `WirelessMode=22;22`, `MldGroup=1;0`. — confirmed
- 2.4 GHz is currently off (`RadioOn=0`, main SSID disabled), so MLO across bands first needs the 2.4 GHz SSID on.
- **DFS:** 160 MHz on 5 GHz uses channels 36–64 (116–128 are in `AutoChannelSkipList`); 52–64 are DFS, so every
  band reload costs a 60 s channel-availability check (ETSI). With 2.4 GHz off, **each reload = about 1–1.5 min
  without Wi-Fi** for the laptop.

### Settings
| Where | Key | Today | 11be (MLO off) | MLO on (optional) |
|---|---|---|---|---|
| `mt7990.b1.dat` (5 GHz) | `WirelessMode` | 17 | **23** | 23 |
| `mt7990.b0.dat` (2.4 GHz) | `WirelessMode` | 16 | **22** (only matters if radio on) | 22 |
| both | `EHT_ApBw` | 3 / 1 | keep (3 = 160 MHz on 5 GHz) | keep |
| both | `VHT_BW`/`HT_BW` | 2/1 (5 GHz) | keep | keep |
| main BSS of each band | `MldGroup` (1st field) | 0 | 0 | **1** on ra0 and rai0 (same SSID + security) |
| main BSS | `EHT_ApEmlsr_mr` (1st field) | 0 | 0 | 1 (EMLSR, as SDK sample) |
| `/var/run/hostapd/hostapd-<if>.conf` | `ieee80211be` | absent | `1` (+ `eht_oper_chwidth`/`eht_oper_centr_freq_seg0_idx` copied from the he/vht values) | same |
| profile `mt7990.1.dualband.dat` | `MloV1` | 0 | 0 | 0 (meaning not verified; leave) |

Wi-Fi 7 certification requires WPA3-SAE with PMF for MLO, and many clients use EHT/MLO only then; the current
security is WPA2/WPA3 transition with PMF optional. Whether the MediaTek driver itself refuses EHT on a WPA2/WPA3
BSS is unknown (guess). Keep transition mode for the first test.

### Script `/xdata/wifi7.sh` (apply / revert / timed test / watcher)
```sh
cat > /xdata/wifi7.sh <<'EOF'
#!/bin/sh
D=/etc/wireless/mediatek; H=/var/run/hostapd; MLO=0; [ -f /xdata/wifi7.mlo ] && MLO=1
log(){ echo "$(date) $*" >> /tmp/wifi7.log; }
reload_band(){ # $1 = ra | rai   (same sequence as zyqtl_reload_wlan_by_hostapd)
  L=$(ls $H/hostapd-$1[0-9].conf 2>/dev/null | sed "s#.*hostapd-##;s#\.conf##")
  for i in $L; do hostapd_cli -p $H -i global raw REMOVE $i; done
  for i in $L; do ifconfig $i down; done
  for i in $L; do hostapd_cli -p $H -i global raw ADD bss_config=$i:$H/hostapd-$i.conf; done
  sleep 3; log "reloaded $1: $(iwconfig ${1}0 2>/dev/null | grep -o 'IEEE 802.11[a-z]*')"; }
hapd_be(){ for f in $H/hostapd-$1[0-9].conf; do [ -f "$f" ] || continue; grep -q '^ieee80211be=' "$f" && continue
  w=$(sed -n 's/^he_oper_chwidth=//p;s/^vht_oper_chwidth=//p' "$f" | head -1)
  s=$(sed -n 's/^he_oper_centr_freq_seg0_idx=//p;s/^vht_oper_centr_freq_seg0_idx=//p' "$f" | head -1)
  sed -i "/^hw_mode=/a ieee80211be=1" "$f"
  [ -n "$w" ] && echo "eht_oper_chwidth=$w" >> "$f"; [ -n "$s" ] && echo "eht_oper_centr_freq_seg0_idx=$s" >> "$f"; done; }
apply(){ cp $D/mt7990.b1.dat /tmp/b1.dat.zyxel; cp $D/mt7990.b0.dat /tmp/b0.dat.zyxel
  sed -i 's/^WirelessMode=17$/WirelessMode=23/' $D/mt7990.b1.dat
  sed -i 's/^WirelessMode=16$/WirelessMode=22/' $D/mt7990.b0.dat
  if [ $MLO = 1 ]; then for b in b0 b1; do sed -i -e 's/^MldGroup=0/MldGroup=1/' -e 's/^EHT_ApEmlsr_mr=0/EHT_ApEmlsr_mr=1/' $D/mt7990.$b.dat; done; fi
  hapd_be rai; reload_band rai
  if iwconfig ra0 >/dev/null 2>&1 && ls $H/hostapd-ra0.conf >/dev/null 2>&1; then hapd_be ra; reload_band ra; fi
  log "applied MLO=$MLO"; }
revert(){ for b in b0 b1; do sed -i -e 's/^WirelessMode=2[23]$/WirelessMode=1'$( [ $b = b0 ] && echo 6 || echo 7)'/' \
    -e 's/^MldGroup=1/MldGroup=0/' -e 's/^EHT_ApEmlsr_mr=1/EHT_ApEmlsr_mr=0/' $D/mt7990.$b.dat; done
  sed -i '/^ieee80211be=/d;/^eht_oper_/d' $H/hostapd-ra*.conf 2>/dev/null
  reload_band rai; [ -f $H/hostapd-ra0.conf ] && reload_band ra; log "reverted"; }
case "$1" in
  apply) apply;;
  revert) revert;;
  test) rm -f /tmp/wifi7.keep; apply; sleep ${2:-300}
        [ -f /tmp/wifi7.keep ] && log "kept" || revert;;
  watch) [ -f /xdata/wifi7.enable ] || exit 0; sleep 120
        while [ -f /xdata/wifi7.enable ]; do
          grep -q '^WirelessMode=23$' $D/mt7990.b1.dat || { sleep 20; apply; }   # zywifid rewrote it
          sleep 15; done;;
esac
EOF
chmod 755 /xdata/wifi7.sh
```

### Steps
1. **Fallback first.** Plug the laptop into **LAN1** for the test if possible (wired SSH survives any Wi-Fi
   failure). Over Wi-Fi only, use the timed test in step 2, which reverts by itself.
2. **Timed test (non-persistent):**
   `nohup /xdata/wifi7.sh test 300 >/dev/null 2>&1 &` — applies, then reverts after 5 min unless
   `touch /tmp/wifi7.keep` is run in time. Expect ~1–1.5 min of no Wi-Fi (reload + DFS CAC), then reconnect and
   check: `iwconfig rai0 | grep 802.11be`, `cat /tmp/wifi7.log`, `grep -E '^(WirelessMode|EHT_ApBw|VHT_BW)' /etc/wireless/mediatek/mt7990.b1.dat`,
   `dmesg | tail -50` (driver errors), and on Windows `netsh wlan show interfaces` (still 802.11ax, 160 MHz link rate).
   If the laptop does not come back, wait for the revert; worst case reboot (power cycle) — nothing is persistent
   yet.
3. **Make it persistent** (only after a Wi-Fi 7 client shows a real gain):
   `touch /xdata/wifi7.enable; grep -q wifi7.sh /xdata/startup.sh || echo '/xdata/wifi7.sh watch >/dev/null 2>&1 &' >> /xdata/startup.sh`.
   The watcher re-applies after boot (120 s delay so zywifid finishes first) and within ~35 s after any GUI/zcfg
   Wi-Fi change rewrites the .dat. Each re-apply costs one extra band reload (another DFS minute).
4. **MLO on** (optional, needs a Wi-Fi 7 MLO client and the 2.4 GHz SSID enabled with the same SSID/password):
   `touch /xdata/wifi7.mlo`, then repeat step 2. Check with `mwctl dev rai0 show zymloinfo` (Zyxel's own query string).
   **MLO off:** `rm /xdata/wifi7.mlo; /xdata/wifi7.sh revert; /xdata/wifi7.sh apply`.

### Undo
```sh
rm -f /xdata/wifi7.enable /xdata/wifi7.mlo; pkill -f 'wifi7.sh watch'
/xdata/wifi7.sh revert                     # back to 17/16, MldGroup 0, no ieee80211be
sed -i '/wifi7.sh/d' /xdata/startup.sh; rm /xdata/wifi7.sh     # remove completely
```
A reboot or any Wi-Fi save in the GUI also restores Zyxel's own .dat/hostapd files (zywifid regenerates them), as
long as `wifi7.enable` is gone.

### Risks
- Short outages on every apply/revert/zywifid rewrite (≈60 s DFS CAC at 160 MHz); clients on the same band all drop.
- Older Intel drivers have had association problems with Multi-Link elements in beacons (guess; keep MLO off while
  the laptop uses this network, update the Killer/Intel driver first).
- EHT/MLO code paths in `mt_wifi.ko` gain exposure: the over-the-air Multi-Link parser bug from page 18 is in the
  MLO path, so turning MLO on widens the radio attack surface. 11be without MLO is the smaller change.
- `/sbin/wifi` (MediaTek lua) must **not** be used for reloading: it regenerates .dat files from uci and would
  overwrite Zyxel's profiles.
- The script was written from static analysis; command syntax (busybox `sed …/a`, `hostapd_cli raw`) matches the
  firmware's own use, but the effect on the driver is untested.

---

## Findings
- **F-3301** — The meta_tst `calibration` trigger is not reachable through atcid TCP 17171 or atci_service: atcid
  writes to meta_tst's `/dev/adb_atci_socket` connection only replies to that connection's own lines (fd chosen by
  current device in `FUN_00406338`; current device set per input at LAB_00408530); no `calibration` string in atcid,
  atci_service or libql_atcmd. — confirmed (code). Closes Q-017.
- **F-3302** — `AT+QBOOTMODE="download"` (0x10ca94) reboots into flash-download mode (`reboot(..,"download")`), not
  META; META boot is selected only by the preloader (`atag,boot`). Unauthenticated LAN reboot, no factory mode. — confirmed
- **F-3303** — `AT+EMETACFG` (modem META switch used by meta_tst) is likely forwardable through atcid's modem
  passthrough; it changes modem mode (cellular outage), not meta_tst; persistence unknown. — guess
- **F-3304** — Factory mode = META protocol (NVRAM/IMEI, proinfo, RF calibration) on USB ACM or a TCP listener;
  the mode is RAM-only, NVRAM writes made in it are permanent. — likely
- **F-3305** — DNS query logging is the hard-coded `-q` in `/etc/init.d/dnsmasq.sh`; zcfg controls only
  DHCP/RA quiet flags; the queries reach flash via syslog-ng `all.log` (always generated by `beLogSetup`) and the
  hourly `logbackup.sh` cron job. — confirmed
- **F-3306** — zcfg's FOTA settings run `crond.sh restart`, which rebuilds `/etc/crontab` from `/etc/crontab.x/*`;
  disabling logbackup must remove `/etc/crontab.x/logbackup`, not only the crontab line. — confirmed
- **F-3307** — `pwrmonitor.txt` is written by `/sbin/rt6056_test.sh` every 5 min (cron), not by
  `pwrmonitor_guishow` (which only reads the last 576 lines). Correction to page 02. — confirmed
- **F-3308** — Zyxel's reload function already maps 11be (`iwpriv set phymode 23/22`, `iwconfig | grep "IEEE 802.11be"`);
  only the .dat generator and zywifid's standards parser lack it. — confirmed
- **F-3309** — zywifid regenerates the complete .dat files and reloads a band with hostapd REMOVE → ifconfig down →
  ADD bss_config; a watcher can re-apply after it. MLO on MediaTek = `MldGroup`/`EHT_ApEmlsr_mr` in .dat
  (`mtkdat.lua`), hostapd only needs `ieee80211be=1`. — confirmed (code) / effect untested
- **F-3310** — The owner's laptop has a Killer AX1675x (Wi-Fi 6E, no 802.11be): enabling Wi-Fi 7 gives it no speed
  gain. — confirmed (Windows driver report)
- **F-3311** — 160 MHz on 5 GHz needs DFS channels 52–64 (116–128 are skipped), so every band reload costs a 60 s
  CAC; with 2.4 GHz off the laptop has no Wi-Fi during it. — likely
- **F-3312** — Old history can be removed from `/xlog` (archives, NVLOG, power log) without side effects; files are
  recreated; zero-overwrite is best effort on eMMC. — likely
