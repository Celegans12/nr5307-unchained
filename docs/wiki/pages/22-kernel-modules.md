# Vendor kernel modules: packet path and user-space interfaces

Round 8, 4 Dec 2026. Static analysis only (Ghidra output in `decompiled/all/*.ko.c`, binaries in
`firmware_fs/rootfs/lib/modules/5.4.238/`, disassembly with `llvm-objdump` in WSL). Nothing was run on the device.
Confidence: **[C]** confirmed in code/config, **[L]** likely, **[G]** guess.

## Which modules load

All 15 targets load at every boot. OpenWrt's `kmodloader` loads each name in `/etc/modules.d/*`, and the files in
`rootfs` and `runtime` are identical. [C]

- `/etc/modules-boot.d` (early): `gps_drv`, `mtk_warp`.
- `/etc/modules.d`: `conninfra`, `gps_drv`, `mt_wifi_cmn`, `mtk_warp`, `connac_if`, `mtk_pci`,
  `mt7990 option_type=6 rro_enable=N intr_option_set=1`, `mt7991`, `mtk_wed`, `hw_nat`,
  `usb_net uether_rx_profile=0 uether_tx_profile=0`, `btmtk_uart`, `mapfilter`, `wifi_md_coex`.
- `bluetooth.ko` loads as a dependency of `btmtk_uart` (`depends=bluetooth`). There is no Bluetooth user space and no
  BT firmware in the rootfs, so a BT controller is probably absent. [L]

## Device-node and file permissions

- Character devices (`/dev/hwnat0`, `conninfra_dev`, `gps_data_link_cdev`/`gpsemi`/`fw_log_gps`, the btmtk node) are
  made by `device_create`. procd's `/etc/hotplug.json` then creates every node that is not in a short whitelist as
  **0600 root**. Nothing in the init scripts does a `mknod` or `chmod` on them. **No vendor character device is
  reachable by a non-root uid.** [C]
- admin is uid/gid 21 (F-1601) and is not in group 0, so group-root write bits give admin nothing. [C]
- debugfs (`mtk_wifi_md_coex/debug_level` 0644, `mt_wifi_cmn`) sits under `/sys/kernel/debug`, which is root-only
  (0700). [L]

| Module | Interface | Mode | Reachable by non-root? |
|---|---|---|---|
| hw_nat | `/dev/hwnat0` ioctl (`hw_nat_ioctl` @0x105cbc, fixed-size copies, index < 0x8000) | 0600 | no |
| hw_nat | 24 `/proc/<dir>/hnat_*`, `dvfs_*`, `hwdvfs_*` (incl. `hnat_dbg` → `hnat_reg_write`) | 0x100 = 0400 | no |
| hw_nat | `/proc/<dir>/gre_ipaddr` | **0x644 = 03104** (a hex/octal mix-up: setgid, sticky, u+x, o+r) | read only |
| mtk_warp | `/proc/warp_ctrl/*` (sscanf writers) | 400 dec = 0620 | no |
| conninfra | `/proc/driver/conninfra_dbg`, `conninfra_test` | 0x1b4 = 0664 | **read** (dump buffer) |
| conninfra | generic netlink "conndump" ops (cmd 1 bind, cmd 3), `.data+0x308…0x498` | flags = 0, no `GENL_ADMIN_PERM` | **yes** |
| gps_drv | `/proc/driver/gpsdl_dbg` (write bounded < 0x100) | 0664 | read |
| mapfilter | **netlink protocol 26** (`recv_nlmsg` @0x1019c0) | no capability check | **yes** |
| mapfilter | `nf_register_sockopt` set 0x771 (`FUN_00106648`, sets AL MAC) | no capability check | **yes** |
| mapfilter | `/sys/kernel/mapfilter/*` sysfs | root write | no |
| mt7990 | debugfs/proc writers via `simple_write_to_buffer(…,0xff,…)` | root | no |
| usb_net | RNDIS control and data from a USB host | physical USB, device mode only | physical |

## Findings

### F-2401 — mapfilter netlink 26: any local uid drives EasyMesh forwarding policy [C code / L impact]
`__netlink_kernel_create(&init_net, 0x1a, …)` is called with `nl_kernel_cfg` set to groups 0 and flags 0.
`recv_nlmsg` checks only that `nlmsg_len` is at least 16 and no larger than `skb->len`. It then calls
`handle_map_command(data+0x10)` with no `netlink_capable()` check. A kernel netlink socket accepts unicast from
any uid, so any local process (admin uid 21, `nobody`, a compromised daemon) can:

- turn on the DNS drop list for 8.8.8.8 and 208.67.222.222 (cmd 7);
- rewrite uplink paths and MAP device roles (cmds 0–2, 0xd);
- install service-prioritisation (DSCP/PCP rewrite) rules (cmds 0xf–0x12);
- turn on traffic separation and VLAN-tag client traffic (cmds 8–0xc).

The module is loaded even with EasyMesh off. Impact: traffic tampering or DoS by an unprivileged user. Not root
code execution.

### F-2402 — mapfilter netlink: out-of-bounds read past the netlink message [C]
Several handlers trust counts inside the message, never `nlmsg_len`:

- `sp_add_rule` (0x104828) loops `count` (u8) × 0x7f bytes, up to ~32 KB, and copies each record into a new rule
  with `memcpy(rule+0x20, p, 0x7f)`.
- `update_map_net_device` loops count × 0x1b.
- `handle_ts_policy` loops count ≤ 0x30 × 0x22.
- `handle_map_command` case 2 `printk`s bytes at +0x13…+0x33.

A 16-byte message therefore makes the kernel read heap memory beyond the skb. That memory lands in rule objects
and in `dmesg`. Large netlink skbs are vmalloc'd, so walking off the end can hit a guard page and oops. The VLAN
bitmaps are safe: `size_of_int` = 32 in `.data`, so the index is ≤ 127 inside the 0x200-byte array. Impact:
local DoS, a small info leak via dmesg. A write primitive was not found.

### F-2403 — mapfilter setsockopt 0x771 sets the 1905 AL MAC without a capability check [C]
Any uid can set `almac`. The pre-routing hook drops 1905 frames whose source equals `almac`, so a spoofed value
silences a chosen mesh neighbour. Low impact.

### F-2404 — hw_nat DS-Lite parser reads the inner IPv4 header 800 bytes past the IPv6 header [C code / G impact]
`ppe_parse_layer_info` (0x10c7ec, instruction at 0xcfc8) and `ppe_parse_layer_med` (0xc3bc) handle IPv6
next-header 4 (IPv4-in-IPv6, DS-Lite). They do `add x21, x21, #0x320` on the `ipv6hdr` pointer and copy 20 bytes
from there. That is pointer arithmetic on a struct pointer (the inner header is at +40, not +800).
`get_five_tule` has the same constant. The parser runs in the HNAT TX hooks (`ppe_fill_table` ←
`tx_cpu_handler_{eth,wifi,modem}`) for forwarded flows. Any remote sender whose IPv6 nh=4 packets are routed
through the box triggers an out-of-bounds read of skb or slab memory in softirq context.

Expected effect: wrong or garbage FOE (hardware NAT) entries, i.e. broken DS-Lite offload. A crash is possible
only if the read leaves mapped memory. `kernel.panic=3` turns any panic into a reboot. There is no direct leak
back to the sender. The same parser also reads VLAN/PPPoE/L4 headers with no `pskb_may_pull`, but on the TX path
the stack has already validated the outer L3 header, so only the tunnel case is a real problem.

### F-2405 — conninfra "conndump" generic-netlink family has no `GENL_ADMIN_PERM` [C perms / L impact]
The ops at `.data+0x308/0x3a8/0x448` are bind (cmd 1) for wifi/bt/gps, plus cmd 3. Their flags byte is 0.
`conndump_nl_bind_internal` records the caller's portid in up to 4 slots. After that,
`conndump_netlink_send_to_native` streams connsys MCU coredumps to the bound socket. Any local uid can register
and receive Wi-Fi/GPS firmware memory dumps when the firmware asserts. An unprivileged user could also occupy all
4 slots and starve mnld/wifi tooling.

### F-2406 — world-readable debug procfs [C]
- `/proc/driver/conninfra_dbg` (0664) returns the root-written dump buffer (register and state dumps) to any reader.
- `gre_ipaddr` is mode 0x644 instead of 0644, i.e. world-readable and owner-execute. Write is root-only. Only GRE
  peer IPs are exposed.
- Debug write commands (`0xdb9db9` unlock in `conninfra_dbg_write`, `hnat_reg_write`) are root-only.

Low impact.

### F-2407 — usb_net RNDIS: unchecked offsets from the USB host [C code / L reachability]
- `rndis_msg_parser` SET (case 5) with OID 0x1010e reads `*(u32*)(buf + BufOffset + 8)`, and BufOffset is never
  checked against the message length. This is the bug fixed upstream in 2022 ("usb: gadget: rndis: check size of
  RNDIS_MSG_SET command").
- `rndis_rm_hdr_mtk` checks `MessageLength < DataOffset + DataLength + 8` in 32-bit arithmetic, which can wrap.
  It then stores `pkt + DataOffset + 8` (up to 4 GiB away) as a packet pointer.

Reachable only from a physical USB host when the port is in device mode. `usb.init` adds `rndis.gs4` to the
gadget, but device mode needs MRD bit 0 (F-1607), so retail units are not affected. Impact: kernel OOB read,
crash, possible kernel memory sent into the network stack.

### F-2408 — no unprivileged LPE path via the vendor character devices [C]
All vendor cdevs are 0600 (procd default), and all procfs write handlers are root or group-root only. The
`copy_from_user` sizes are bounded: hw_nat ioctl uses fixed sizes, `gre_ipaddr` < 0x20, `conninfra_dbg` ≤ 0xff,
`gps_dl_procfs_write` < 0x100. No `copy_to_user` of an uninitialised struct was found; hw_nat case 4 copies a
buffer it first filled from user space and then overwrote. The kernel-side admin→root candidates are therefore
F-2401, F-2402 and F-2405 (which give DoS, policy tampering and leaks, not code execution). admin already has root
through F-1604 and F-1805/F-1806.

### F-2409 — mitigations [C/L]
- vermagic `5.4.238 SMP mod_unload modversions aarch64` (no PREEMPT).
- Per-task stack canary (`sp_el0+0x420`) in most functions with arrays (hw_nat 36, mtk_warp 20, btmtk_uart 24,
  conninfra 18 `__stack_chk_fail` sites), which suggests `STACKPROTECTOR_STRONG` + `_PER_TASK`.
- `__check_object_size` in the usercopy paths → `HARDENED_USERCOPY`.
- TTBR0 swapping around uaccess → `ARM64_SW_TTBR0_PAN`.
- `check_copy_size` "Buffer overflow detected" traps.
- sysctl: no `kptr_restrict`/`dmesg_restrict` set (kernel defaults apply), `kernel.panic=3`,
  `fs.suid_dumpable=2` with `core_pattern=/tmp/…`, `bpf_jit_enable=1`.

### Not covered / open
- `mtk_warp`/`mtk_wed` do DMA ring and WO-MCU management. No L3/L4 header parsing of forwarded packets was found;
  the WO firmware is the trust boundary there. [L]
- `mapfilter` 1905 hook (`add_discovery_inf_vstlv`): bounds look correct for linear skbs (it skips non-linear
  ones). `parse_skb_2_iptcp` assumes a 20-byte IPv4 header (only with load balancing on). [L]
- Wi-Fi private ioctls (`iwpriv`) live in `mt_wifi.ko`, not reviewed here. wext "get" privates (odd numbers) need no
  `CAP_NET_ADMIN`. Next target.
- Upstream `bluetooth.ko` at 5.4.238 lacks later L2CAP/SCO fixes. With no controller, only the local socket
  surface remains. [G]
