# PEAK hunt H2 - ESXi / vCenter staging tradecraft and the Contracon ESXi locker (Gentlemen code lineage)

> Limits: derived from SOCRadar "Contracon ransomware, The Gentlemen, Krybit" (2026-12-10). The vendor recovered the affiliate's staging toolkit from an exposed Python http.server (185.103.164.75) and published script NAMES and purposes (esxi_patch.py, vcenter_extract.py, ntfs_vcenter_extract.py, esxi_ssh_enable.py, guest_exec.py, deploy_sniff.sh, blitz_local.sh, launch_all.sh, launch_idle.sh, launch_stale.sh, push_banner.sh) but NOT their source code, exact datastore request shapes, cron lines or command syntax. No evidence that guest_exec.py (CVE-2023-20867) was run; exploit_syno.sh (CVE-2024-10441) failed; pivot_test.sh (CVE-2025-36604) was an assessment only. The locker hash, flags, extension, note and persistence paths below are published. ESXi commands are standard but can differ between releases - verify on your build. Queries not run on real telemetry.

## Prepare

**Hypothesis.** If the Contracon affiliate reached our virtualisation layer (typically after FortiGate secrets gave VPN/LDAP access, see H1), then ESXi hosts or vCenter show: root API logins that enable SSH (TSM-SSH via pyVmomi), unexpected large Range/PUT activity against datastore /folder/ paths (offline VMDK edits that overwrite the root shadow hash, or extraction of vCenter disks), tcpdump-uw capturing on vmk0 from a cron entry every 5 minutes (targeting LDAP, HTTP and DSM port 5000), a hidden binary /bin/.vmware-authd with matching /etc/rc.local.d/local.sh and @reboot cron persistence, banner.txt / README-CONTRACON.txt (and a rewritten /etc/motd), and VM power-off or kill commands followed by .t3zkep files on datastores.

**ATT&CK.** T1078 (Valid Accounts), T1021.004 (Remote Services: SSH), T1059.004 (Unix Shell), T1053.003 (Scheduled Task/Job: Cron), T1040 (Network Sniffing), T1555 (Credentials from Password Stores), T1018 (Remote System Discovery), T1486 (Data Encrypted for Impact), T1490 (Inhibit System Recovery).

**Data sources.** ESXi syslog forwarded to SIEM (`/var/log/hostd.log`, `/var/log/shell.log`, `/var/log/auth.log`, `/var/log/vobd.log`); vCenter events and VPXD logs; datastore browser HTTP access in reverse-proxy / hostd logs; `sigma/04_linux_esxi_contracon_vmware_authd_note_or_t3zkep.yml` where a file-integrity feed exists; YARA rule 2 (hash) and rule 1 (note) over datastore and backup copies.

**Scope window.** 2026-09-01 to today (staging activity 2026-10-03..07); extend to the age of the oldest suspect FortiGate config change.

## Execute

1. SIEM: search ESXi/vCenter logs for SSH service enable events and root logins from non-management addresses; correlate with `kql/k1` hits on the same organisation's FortiGate.
2. Live triage on each ESXi host (read-only; run from a trusted console):

```bash
# Author: Jarmi
ls -la /bin/.vmware-authd 2>/dev/null && sha256sum /bin/.vmware-authd   # published locker SHA256 470d681572ffde9b13e680d069be86bbba37120e4855e64efadc7aeb7cdf699d
cat /etc/rc.local.d/local.sh                                             # look for added lines launching a binary from /bin or /tmp
cat /var/spool/cron/crontabs/root                                        # @reboot entries; entries every 5 minutes calling a capture script
ps -c | grep -i tcpdump-uw                                               # packet capture on vmk0 (deploy_sniff.sh behaviour)
cat /etc/motd                                                            # Contracon copies README-CONTRACON.txt here; the note contains the ESXi root password
find /vmfs/volumes -maxdepth 3 \( -name 'README-CONTRACON.txt' -o -name 'banner.txt' -o -name '*.t3zkep' \) 2>/dev/null | head -50
esxcli system settings kernel list -o execInstalledOnly                  # hardening state: should be TRUE
grep -iE 'ssh|tsm' /var/log/hostd.log | tail -100
```

3. Datastore access: review hostd / reverse-proxy logs for HTTP PUT or Range requests to `/folder/` paths on `.vmdk` files of vCenter or domain-controller VMs (esxi_patch.py edits the root shadow hash inside a VMDK; vcenter_extract.py / ntfs_vcenter_extract.py parse ext4 and NTFS over the datastore API). The exact request shape is not published - treat any non-backup PUT to a VMDK as suspicious.
4. vCenter: check for unexpected local accounts and password changes on root of the VCSA, and for guest operations (VMware Tools) from unknown principals (CVE-2023-20867 tooling was staged).
5. Sweep datastores and backup repositories with YARA rules 1 and 2 (`yara -r contracon_krybit_edr_killer_2026.yar /vmfs/volumes/<datastore>` from a mounted copy, not on the production host).
6. Veeam / NAS: check Veeam servers for inbound connections to TCP 6170 and patch state for CVE-2024-40711 and CVE-2023-27532 (stage_veeam.ps1 fetched 37 ysoserial files and targeted 6170); check Synology DSM for CVE-2024-10441 attempts and Dell Unity for CVE-2025-36604.

## Act

**Success criteria.**
- Benign: no /bin/.vmware-authd, rc.local.d and root crontab match the baseline, no tcpdump-uw outside change windows, SSH disabled unless documented, execInstalledOnly enabled.
- Malicious: any published artifact, a capture cron every 5 minutes, VMDK writes by a non-backup principal, or encrypted .t3zkep files.

**False positives.** Admins running tcpdump-uw for troubleshooting; backup proxies using datastore HTTP access; vendor scripts in local.sh (baseline them).

**Escalation / action on match.**
- Isolate management networks, keep VMs running if not yet encrypted, capture `/var/log`, the crontab, local.sh and the binary before any reboot (the @reboot entry and local.sh relaunch the locker).
- The ransom note carries the ESXi root password: rotate root on every host and VCSA, assume captured LDAP/HTTP credentials from the sniffing cron are compromised.
- Enable lockdown mode and execInstalledOnly, restrict SSH, remove persistence in all three places (binary, local.sh, cron) in one change.
- Do NOT restore from backups until Veeam servers are checked (H2 step 6).

## Knowledge

Hypervisor attacks often skip the guest entirely: editing a VMDK offline or reading it over the datastore API bypasses guest EDR. Persistence on ESXi is small and textual (local.sh, cron, a hidden /bin file) - hash and diff it against a known-good baseline. A locker that needs --password and --path, launched by wrapper scripts across many hosts, means the operator had root on each host first: the detection opportunity is the access, not the encryption.
