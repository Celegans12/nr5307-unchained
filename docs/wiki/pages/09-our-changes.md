# Our changes to the device

Authoritative list with original values and undo commands: [`../../BASELINE_before_root.md`](../../BASELINE_before_root.md).

## Root method (4 Dec 2026)
- Logged in to the web UI as admin (owner typed the password).
- From the browser console, `PUT /cgi-bin/DAL?oid=ddns&sessionkey=…` with an UpdateURL that starts with a newline and a
  cron line `* * * * * mkdir /tmp/cron-<id>.lock && { <command>; :`, and a HostName that closes the brace after
  resetting the DDNS fields and deleting `/var/spool/cron/ddns/root`. Each command runs once at the next minute as
  root and leaves DDNS off and empty. Commands longer than roughly 200 characters are rejected
  (`ZCFG_INVALID_PARAM_VALUE`). (F-033)
- Unlike tikketak's script, nothing was downloaded from an external server.
- dropbear was already running on port 22 with an empty `/etc/dropbear/authorized_keys` (tmpfs); the firewall opens 22
  once `Device.X_ZYXEL_RemoteManagement.Service.5.Mode=LAN_ONLY`.

## Persistence
- tikketak's ZyEE trick: container `scripttrigger` with `lxc.hook.pre-start = /xdata/startup-trigger.sh`; the hook
  launches `/xdata/startup.sh` (restores SSH key and saved host keys) and exits 1 so the container never starts.
- Lesson: `zyeecmd stop` sets `ExecEnv.Enable=false` and the container is no longer started at boot. The container
  must be started once *without* the hook in the runtime config so Enable=true is saved.

## Disabled
- TR-069 (`EnableCWMP=0`), Odido management APN (`AccessPoint.2.Enable=0`), periodic FOTA (`PeriodicCheckEnable=0`).
