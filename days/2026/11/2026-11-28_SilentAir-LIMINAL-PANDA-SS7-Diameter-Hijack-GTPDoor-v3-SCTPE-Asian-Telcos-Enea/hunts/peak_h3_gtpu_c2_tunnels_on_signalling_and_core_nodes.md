# PEAK hunt H3 - GTPDoor v3 C2 inside GTP-U on signalling and packet core nodes

> Limits: derived from the Enea Threat Intelligence Unit report "The Enemy Within. Tracking LIMINAL PANDA and SilentAir through Mobile Networks" (2026-11-11), with HaxRob (Feb 2024, GTPDoor v1/v2) and the POST Luxembourg public report (July 2026) as context. Published: GTPDoor v3 moved C2 from GTP-C to GTP-U with the payload after the TEID, kept the v1/v2 default XOR key (changeable), uses libpcap instead of a raw socket (hidden from netstat/lsof), dropped the v2 ACL, acts mainly as a backup channel, opens exfiltration tunnels with a modified SGSNemu, launches processes including SSH, moves laterally via EchoBackdoor and hides activity with file deletion and timestomping; half of tunnels last under 21 minutes, very few exceed 24 h. Not published: file names, paths, persistence, C2 addresses, ports beyond the GTP-U standard, strings. Two MD5 hashes (35f0d4d0c5519a2957338e448fce53bc GTPDoor v3, da35d98c9a22e8ede93595d21fe7e63e SCTPE) came via a summary and are medium/low confidence. Queries not run on real telemetry.

## Prepare

**Hypothesis.** If LIMINAL PANDA implanted GTPDoor v3 on a Linux node in this core, then that host (often a node that is not a UPF/GGSN/SGSN) exchanges GTP-U on UDP/2152 with peers outside the GTP inventory, a non-capture process holds an AF_PACKET socket, tunnels repeat with a large share under 21 minutes, and the host shows SSH launched from temporary-directory parents plus timestomping or log deletion.

**ATT&CK.** T1095 (Non-Application Layer Protocol), T1573.001 (Encrypted Channel: Symmetric Cryptography, XOR), T1040 (Network Sniffing, libpcap capture), T1021.004 (Remote Services: SSH), T1070.004 (File Deletion), T1070.006 (Timestomp).

**Data sources.** Core firewall / packet broker flows and Suricata (`suricata/silentair_signalling_gtpu_diameter.rules` sid 9196001), Defender for Endpoint `DeviceNetworkEvents` (`kql/k3_gtp_u_flows_to_non_upf_hosts_and_short_tunnels.kql`), auditd (`sigma/02_linux_auditd_afpacket_socket_by_non_capture_tool.yml`), process creation (`sigma/01`, `sigma/03`, `sigma/04`), file scanning (`yara/silentair_gtpdoor_v3_hunting.yar`).

**Scope window.** 90 days of flow data where retained (Enea: frequent attempts early in an infection, longer gaps later); all STP, DRA, HLR/HSS, SGSN/GGSN, PGW/UPF and OSS hosts.

## Execute

1. Run `kql/k3` and review Suricata sid 9196001 alerts. Any host outside `$GTP_U_NODES` that speaks GTP-U is a lead; on GTP nodes themselves, look for GTP-U peers not in the eNodeB/gNodeB or roaming inventory. Remember GTP-U volume is orders of magnitude above GTP-C: filter by peer, not by volume.
2. On each lead host, list processes holding packet sockets (libpcap does not show as a listening UDP socket):

```bash
# Author: Jarmi
# packet sockets with owning process (ss -0 = AF_PACKET)
ss -0 -p
# raw table: inode column maps to socket:[inode] in /proc/<pid>/fd
cat /proc/net/packet
for ino in $(awk 'NR>1{print $NF}' /proc/net/packet); do
  ls -l /proc/[0-9]*/fd 2>/dev/null | grep -B1000 "socket:\[$ino\]" | grep '^/proc' | tail -1
done
```

3. Confirm auditd coverage and query it:

```bash
# Author: Jarmi
auditctl -a always,exit -F arch=b64 -S socket -F a0=0x11 -k afpacket
ausearch -k afpacket -i | grep -E 'exe=' | sort | uniq -c | sort -rn
```

4. Hash and scan unknown ELF files from process images and writable paths:

```bash
# Author: Jarmi
find / -xdev -type f -perm -u+x -newermt "$(date -d '-180 days' +%F)" 2>/dev/null | xargs -r md5sum | \
  grep -E '35f0d4d0c5519a2957338e448fce53bc|da35d98c9a22e8ede93595d21fe7e63e'
yara -r -s yara/silentair_gtpdoor_v3_hunting.yar /proc/*/exe /tmp /var/tmp /dev/shm /opt /usr/local 2>/dev/null
```

5. Look for SCTPE in parallel: a user-level process (not the signalling stack) with file descriptors on the SCTP association of the STP/DRA (`cat /proc/net/sctp/assocs`, `ss -A sctp -p`).
6. Review SSH sessions and process trees for SSH spawned by unknown parents (`sigma/04`), and for timestomping or `/var/log` deletion (`sigma/03`). Compare file mtime against ctime on suspect binaries; timestomped files keep a recent ctime.

## Expected results

- Clean: GTP-U only between radio, SGW-U/UPF and partner GTP peers; AF_PACKET sockets held by DHCP, LLDP, probes and IDS; no ELF matching the hunting rules outside packaged GTP tooling.
- Suspicious: a signalling or OSS host with GTP-U peers, an unpackaged process on AF_PACKET, repeated sub-21-minute GTP-U sessions to the same external peer, mtime/ctime mismatch on that binary.

## False positives

- Test GTP emulators (sgsnemu, osmo tools) on lab or staging hosts, packet brokers and DPI probes.
- New UPF / GGSN nodes not yet in the inventory variables.

## Action on match

- Do not reboot or kill first: acquire memory and the binary (libpcap implants may hold the XOR key and config only in memory), then isolate the host at the core firewall while keeping signalling service continuity.
- Rotate SSH keys and credentials reachable from the node; check peers for EchoBackdoor, SIGTRANslator and Cordscan per the LIMINAL PANDA toolset.
- Block GTP-U from non-inventory peers at the Gi/SGi and S8 edges; report to the national CERT and the GSMA T-ISAC.

## Knowledge

A sniffing implant has no listening port, so port-based inventory (netstat, ss -lun, lsof -i) misses it; the evidence lives in packet-socket tables, auditd and flow placement. Putting C2 inside the highest-volume protocol of the core (GTP-U) trades stealth for a placement anomaly: GTP-U should only flow between known nodes.
