# PEAK hunt H1 - CIP tag writes from unexpected sources (TURNTAG / STRUVITE)

> Limits: Dragos (2026-12-09) published no network IOCs for TURNTAG. This hunt looks for the behaviour Dragos describes (read, write, read back over TCP 44818 with CIP tag services) and for pylogix library defaults verified in its source (release 1.1.8). Commands were not run against production captures.

## Prepare

**Hypothesis.** If STRUVITE or a copycat used TURNTAG-style tooling against our controllers, a host outside the engineering set opened EtherNet/IP sessions to Logix controllers and sent CIP Write Tag (`0x4D`), Write Tag Fragmented (`0x53`) or Read-Modify-Write (`0x4E`) requests, usually preceded by reads of the same tags.

**ATT&CK.** ICS T0855 (Unauthorized Command Message), ICS T0836 (Modify Parameter), ICS T0838 (Modify Alarm Settings), ICS T0878 (Alarm Suppression), ICS T0869 (Standard Application Layer Protocol).

**Data sources.** OT span or TAP captures, Zeek with the CISA ICSNPP ENIP/CIP plugin (`cip.log`, `enip.log`), Suricata alerts from `../suricata/turntag_struvite_cip_tag_writes.rules` (sids 902780004-902780007), firewall logs via `../kql/k2_internet_sourced_ethernetip_allowed_by_firewall.kql`, Windows endpoints via `../sigma/01_ethernetip_connection_from_non_engineering_host.yml` and `../kql/k1_ethernetip_sessions_by_process_and_device.kql`.

**Baseline.** The list of hosts allowed to write to each controller (engineering workstations, HMIs, historians that write setpoints), and their usual write volume per day.

## Execute

1. Extract all CIP write-type services per source and controller:

```bash
# Author: Jarmi
zeek -C -r ot_span.pcap icsnpp/enip
zeek-cut ts id.orig_h id.resp_h cip_service < cip.log |
  grep -Ei 'write|read_modify_write' |
  grep -v -F -f cip_writer_allowlist.txt |
  awk '{print $2, $3, $4}' | sort | uniq -c | sort -rn
```

2. For each unexpected source, check for the read-write-read pattern on the same controller within minutes (TURNTAG records values, writes, then verifies).
3. Look for pylogix defaults on the wire (Forward Open vendor `0x1337`, originator serial `42`):

```bash
# Author: Jarmi
tshark -r ot_span.pcap -Y 'cip.cm.vendor == 0x1337' -T fields -e frame.time -e ip.src -e ip.dst | sort -u
```

4. For sources on the internet, pull firewall history from 2026-07-26 onward and compare with the wave-2 window (2026-07-28 to 2026-07-31).

## Act with Knowledge

**Expected benign results.** HMIs writing operator setpoints, historians writing back, integrator scripts during commissioning, OT inventory tools that read only.

**Escalation criteria.** Any write from an internet source; any write from an IT, VPN or user subnet without a change ticket; a source writing to several controllers in a short window; writes to alarm, bypass, shutdown or limit tags. Escalate to OT incident response and run H2 on every controller the source touched.

**Output.** A CIP writer allow-list per controller, firewall changes, and the controller list for H2.
