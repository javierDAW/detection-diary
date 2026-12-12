---
date: 2026-12-12
title: "TURNTAG: STRUVITE's pylogix tool rewrites tag values on internet-exposed CompactLogix controllers"
clusters: ["STRUVITE"]
cluster_country: "Unattributed (Dragos makes no state attribution)"
techniques_enterprise: [T1595.001, T1595.002, T1588.002, T1059.006]
techniques_ics: [T0883, T0846, T0888, T0861, T0869, T0855, T0836, T0838, T0878, T0858, T0892, T0809, T0831, T0827, T0880]
platforms: [ot-ics, network-edge]
sectors: [water, wastewater, oil-and-gas, manufacturing, energy]
category: ot-ics
---

# TURNTAG: STRUVITE's pylogix tool rewrites tag values on internet-exposed CompactLogix controllers

## TL;DR
On 2026-12-09 Dragos named TURNTAG, the tenth known ICS malware, and STRUVITE, the group that used it. TURNTAG is a small set of Python scripts built on the open-source pylogix library. Between 2026-07-28 and 2026-07-31 it ran at least 21 operations against more than 300 internet-exposed Rockwell CompactLogix controllers in water, wastewater, oil and gas and manufacturing; about 97% of the targeted controllers show at least one write that changed a value. It needed no exploit and no credentials: it used the same CIP tag read and write services as engineering software. This was the quiet second wave after the 2026-07-26/27 MicroLogix lockouts at more than 100 US water utilities ([Day of 2026-08-16](../../08/2026-08-16_MicroLogix-Lockout-US-Water-PLC-Reconfiguration/)). It matters today because the controllers kept running on the altered values, the most affected family (CompactLogix 5370) cannot use CIP Security, and no patch fixes it.

## Attribution and confidence
- **Cluster:** STRUVITE (Dragos designation, December 2026). It joins PLC-focused activity that Dragos tracked in separate threads since March 2026.
- **Confidence:** **high** that TURNTAG and the second wave are one operation (Dragos analysed the tool and its operational logs); **medium** that the first (MicroLogix) wave is the same actor, because Dragos verified session logs but could not analyse that tool; **low** for any national link.
- **Discovery:** Dragos found TURNTAG in November 2026 after a persona calling itself "The American Reckoning" released material it tied to the July attacks; Dragos says it verified the material.
- **LLM use:** Dragos assesses with **low** confidence that a language model generated the target values and configuration files, and possibly the scripts, and states that any such use added no new ICS capability.

| Candidate | What the sources say | Assessment |
|---|---|---|
| STRUVITE | New Dragos group; Stage 2 of the ICS Cyber Kill Chain; picks controllers by exposure and location; seen in water, electric, oil and gas, manufacturing | Accepted cluster for this case |
| BAUXITE / CyberAv3ngers (IRGC-linked persona) | US government attributed earlier PLC attacks to Iran-affiliated actors; Dragos has **not** corroborated a link | Possible overlap, unconfirmed |
| "The American Reckoning" | Released related artifacts in November 2026 | Leak source; not shown to be the operator |

**Genealogy in this repository:** this is the follow-up to [MicroLogix Lockout (2026-08-16)](../../08/2026-08-16_MicroLogix-Lockout-US-Water-PLC-Reconfiguration/), which covered wave 1 before anyone had a name or a tool. Related by method: [BAUXITE / CyberAv3ngers AA26-097A (2026-05-03)](../../05/2026-05-03_BAUXITE-CyberAvengers-AA26-097A/) and [PLC2Shell (2026-12-05)](../2026-12-05_PLC2Shell-CVE-2026-127148-CODESYS-Control-Online-Services-PreAuth-RCE-Limes-Security/). New here: the second wave, the tool, its library, and a group name.

## Kill chain — summary table
| Stage | MITRE | Detail |
|---|---|---|
| 1. Find exposed controllers | T0883, T1595.001, T1595.002, T0846 | Internet-wide search for EtherNet/IP on TCP 44818; Dragos says STRUVITE selects by exposure and location, not by organisation |
| 2. Wave 1 lockout (MicroLogix) | T0858, T0809, T0892, T0855 | 2026-07-26/27, about 1,800 MicroLogix 1100/1400: stop, erase memory, change password and IP; tool probably based on EtherSploit/IP (unconfirmed) |
| 3. Prepare TURNTAG input | T0861, T1588.002, T1059.006 | Operator-supplied controller lists and value files; values guessed from tag names; possible LLM help |
| 4. Connect and read | T0869, T0888 | pylogix session over TCP 44818: RegisterSession, Forward Open, read and record current tag values |
| 5. Write new values | T0855, T0836, T0838, T0878 | CIP Write Tag services; alarm and fault timers extended, bypass and shutdown bits forced, limits out of range, notifications off |
| 6. Verify | T0888 | Reconnect and read back; at least 21 operations in four days; about 97% of targets show an altered value |
| 7. Physical effect | T0831, T0827, T0880 | Wave 1: utility offline, pressure loss, manual operation, boil-water advisories; wave 2: controllers keep running on altered values |

![TURNTAG kill chain](./kill_chain.svg)

The left lane follows the controller from exposure to physical effect; red badges mark the steps that change the process (lockout, writes, effect). The right lane shows STRUVITE's side: target lists, value files, the pylogix library and its default protocol fingerprints. The detection anchors are EtherNet/IP sessions and CIP writes from hosts that are not engineering workstations, the pylogix Forward Open identity, and a diff of live tag values against an offline baseline.

## Stage-by-stage detail

### Stage 1 — Find exposed controllers (T0883, T1595.001, T1595.002, T0846)
EtherNet/IP explicit messaging listens on TCP 44818 and implicit I/O on UDP 2222. An unauthenticated ListIdentity request (encapsulation command `0x63`) returns vendor, product name, revision and serial, which is enough to sort a scan by product family. Dragos says STRUVITE goes straight to internet-reachable controllers and has not been seen breaking into an IT network first; its reconnaissance began with one vendor in two countries (low-confidence link) and widened to several vendors.

```text
TCP 44818   EtherNet/IP explicit messaging (CIP)  <- TURNTAG
UDP 44818   ListIdentity discovery
UDP/TCP 2222  EtherNet/IP implicit I/O             <- Dragos: disable port forwarding
```

### Stage 2 — Wave 1: MicroLogix lockout (T0858, T0809, T0892, T0855)
On 2026-07-26/27 automated tooling hit about 1,800 MicroLogix 1100 and 1400 controllers (Dragos' blog rounds this to nearly 2,000). Actions: stop the controller, erase memory, change the password and change the IP address. More than 100 US water utilities in at least 12 states were affected; one utility went offline, others lost pressure, switched to manual operation and issued boil-water advisories. Dragos thinks the tool was probably based on EtherSploit/IP but could not obtain it. pylogix does **not** support MicroLogix, so wave 1 used a different tool. Recovery for these models follows Rockwell's SD1790 procedure.

### Stage 3 — Prepare TURNTAG input (T0861, T1588.002, T1059.006)
TURNTAG has no adaptive logic. The operator supplies the controller list and the values in predefined configuration files; Dragos assesses with **moderate** confidence that the values were guesses based on tag names. That implies earlier tag enumeration. pylogix offers `GetTagList()`, which sends CIP service `0x55` (Get Instance Attribute List) to the Symbol object (class `0x6B`); this is library behaviour, not a Dragos finding.

### Stage 4 — Connect and read (T0869, T0888)
pylogix (checked: release 1.1.8 from PyPI) talks to CompactLogix, ControlLogix and Micro8xx controllers. Its default session leaves fixed values on the wire that can be matched without decryption, because EtherNet/IP is cleartext:

```text
RegisterSession (0x65)  sender context = library version string, e.g. "1.1.8   "
Forward Open (0x54) / Large Forward Open (0x5B) via SendRRData (0x6F):
    originator vendor ID 0x1337, originator serial 42, timeout multiplier 3
    bytes: 37 13 2A 00 00 00 03
    O->T connection ID 0x20000002, priority/tick 0A 0E
SendUnitData (0x70)     first sender context = ASCII "We're" (57 65 27 72 65 00 00 00)
ListIdentity (0x63)     sender context = FA 00 "HiMom" 00
```

These are defaults of the public library. Dragos has not said whether TURNTAG changed them, so they are **medium**-confidence hunting pivots: any script built on pylogix, including legitimate integrator tools, will show them.

### Stage 5 — Write new values (T0855, T0836, T0838, T0878)
TURNTAG first records the current value of each tag, then writes the new value from its list. In pylogix a write is CIP `Write Tag` (`0x4D`), `Write Tag Fragmented` (`0x53`) for large values, or `Read-Modify-Write Tag` (`0x4E`) for single bits; batches can be wrapped in `Multiple Service Packet` (`0x0A`). The values Dragos reports:

- alarm and fault timers extended;
- bypass and shutdown-status bits forced;
- operating limits moved outside their normal range;
- equipment switched on;
- alarm notifications disabled or redirected.

The controllers were not locked out and kept running on the new values, so nothing obvious alerted operators. Tag writes are allowed while a Logix controller is in Run mode; the keyswitch blocks program downloads and mode changes, not online tag writes (Rockwell behaviour, stated here as background). Rockwell's per-tag **External Access** setting (Read/Write, Read Only, None) is the controller-side control.

### Stage 6 — Verify (T0888)
TURNTAG reconnects and reads the tags back to confirm the change. Dragos counted at least 21 operations in four days and about 97% of targeted controllers with at least one value-altering write. In Dragos testing TURNTAG failed against CompactLogix controllers with **CIP Security** enabled; CompactLogix 5370, the most affected family, does not support it.

### Stage 7 — Physical effect (T0831, T0827, T0880)
Dragos' impact assessment: where a water site has no independent safeguard, the changes could overflow tanks or build pressure; oil and gas systems would most likely trip to shutdown. The second wave's real consequences are not public. The key point for defenders is that a controller can look healthy on the HMI while running with silenced alarms and wider limits.

## Detection strategy

### Telemetry that matters
- OT network monitoring with an EtherNet/IP/CIP parser: Zeek with the CISA ICSNPP ENIP/CIP plugin (`enip.log`, `cip.log`), Suricata 7 `enip` app-layer, or a commercial OT sensor.
- Perimeter and cellular-router firewall logs for TCP 44818, UDP 44818 and UDP/TCP 2222 (Sentinel `CommonSecurityLog`).
- Windows hosts on OT networks: Sysmon EID 3 (network connection), EID 1 (process creation), EID 11 (file create); Defender XDR `DeviceNetworkEvents`, `DeviceProcessEvents`, `DeviceFileEvents`.
- Controller-side: offline backups of the program **and of tag values**, Studio 5000 compare, controller change log and fault log.

### Detection coverage
No IOC (hash, address, domain) has been published. Everything below is protocol, behaviour or library-default logic and is labelled with its confidence; none has run against real traffic.

| Engine | File | Logic |
|---|---|---|
| Sigma | [01](./sigma/01_ethernetip_connection_from_non_engineering_host.yml) | Windows host opens TCP 44818 / 2222 and is not engineering software or an allow-listed host (medium) |
| Sigma | [02](./sigma/02_python_process_opens_ethernetip_session.yml) | `python.exe` / `pythonw.exe` connects to TCP 44818: scripted CIP client (medium) |
| Sigma | [03](./sigma/03_pylogix_library_written_to_disk.yml) | pylogix files land in a Python `site-packages` folder (low, inventory) |
| Sigma | [04](./sigma/04_firewall_allows_internet_to_ethernetip.yml) | Firewall allows a public source to TCP/UDP 44818 or 2222 (high as exposure) |
| KQL | [k1](./kql/k1_ethernetip_sessions_by_process_and_device.kql) | EtherNet/IP connections per device and process, scripted clients flagged |
| KQL | [k2](./kql/k2_internet_sourced_ethernetip_allowed_by_firewall.kql) | Allowed public sources to 44818 / 2222 in `CommonSecurityLog` |
| KQL | [k3](./kql/k3_pylogix_install_and_tag_write_scripts.kql) | `pip install pylogix`, pylogix files and scripts that import it |
| YARA | [turntag](./yara/turntag_pylogix_tooling.yar) | pylogix library defaults (medium); bulk tag-write script (low); pcap with pylogix Forward Open identity (medium) |
| Suricata | [rules](./suricata/turntag_struvite_cip_tag_writes.rules) | sids 902780001-902780007: internet to 44818, pylogix ListIdentity / RegisterSession / Forward Open / SendUnitData fingerprints, CIP writes and tag enumeration from non-engineering sources |

### Threat hunting hypotheses
- **H1** — a host outside the engineering set has sent CIP writes to a controller: [peak_h1](./hunts/peak_h1_cip_tag_writes_from_unexpected_sources.md).
- **H2** — a controller runs with tag values that differ from the last known-good backup: [peak_h2](./hunts/peak_h2_live_tag_values_vs_offline_baseline.md).
- **H3** — a controller is reachable from the internet or through a forwarded cellular port: [peak_h3](./hunts/peak_h3_ethernetip_exposure_and_external_access_settings.md).

## Incident response playbook

### First 60 minutes (triage)
1. Remove internet reachability of TCP 44818, UDP 44818 and UDP/TCP 2222: close port forwards on cellular routers and firewalls, through the OT change process and with operations informed.
2. Put physical safeguards first: confirm local high-level and high-pressure interlocks, and staff manual rounds where alarms may be silenced.
3. For each exposed controller, export the current tag values (read-only) **before** changing anything; this is the evidence of what was written.
4. Compare against the last offline backup of tag values; list every alarm timer, bypass bit, limit and notification tag that differs.
5. Pull firewall and flow history for 44818 / 2222 from 2026-07-26 onward and list every external source.
6. Do not cold-restart or re-download as a first move; agree the safe state with process engineers.

### Artifacts to collect
| Artifact | Path | Tool | Why |
|---|---|---|---|
| Current tag values | Controller | Studio 5000 export, or a read-only pylogix script on the engineering host | Evidence of altered values |
| Program and tag baseline | Backup share, `*.ACD` / `*.L5X` | Studio 5000 compare | Known-good reference |
| Controller logs | Controller change log / fault log | Studio 5000, controller web page | Times of writes, faults, mode changes |
| Router / firewall logs | Cellular router, perimeter firewall | Vendor export, SIEM | External sources on 44818 / 2222 |
| OT packet capture | Span / TAP near the controller | Zeek + ICSNPP, Wireshark `enip`/`cip` | CIP services, pylogix fingerprints |
| Router configuration | Port-forward and NAT tables | Router CLI or web UI | How the controller was reachable |

### IR queries and commands
```bash
# Author: Jarmi -- Zeek with ICSNPP-ENIP: CIP services seen per source/destination (read-only analysis of captures)
zeek -C -r ot_span.pcap icsnpp/enip
zeek-cut ts id.orig_h id.resp_h cip_service < cip.log | sort | uniq -c | sort -rn | head -50
# CIP write-type services only (Write Tag, Write Tag Fragmented, Read-Modify-Write)
zeek-cut ts id.orig_h id.resp_h cip_service < cip.log | grep -Ei 'write|read_modify_write|0x4d|0x53|0x4e'
# pylogix Forward Open identity (vendor 0x1337, serial 42) in a capture
tshark -r ot_span.pcap -Y 'cip.cm.vendor == 0x1337 && cip.cm.orig_serial_num == 42' -T fields -e frame.time -e ip.src -e ip.dst
```
```kql
// Author: Jarmi -- Sentinel: allowed public sources to EtherNet/IP since the campaign start
CommonSecurityLog
| where TimeGenerated > datetime(2026-07-26)
| where DestinationPort in (44818, 2222)
| where not(ipv4_is_private(SourceIP))
| where DeviceAction in~ ("allow", "accept", "permitted", "pass")
| summarize Hits = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by SourceIP, DestinationIP, DestinationPort
```

### Containment, eradication, recovery
- Containment: block the paths, not the controller. Allow EtherNet/IP only from named engineering hosts through a VPN or jump host with MFA.
- Eradication: restore tag values from the offline baseline and verify with a fresh read; for wave-1 MicroLogix units apply SD1790 (factory reset, re-download a known-good project).
- Hardening: set External Access to Read Only or None on tags that never need writes from the network; enable CIP Security on CompactLogix 5380 and ControlLogix 5580 with supported firmware; plan segmentation or replacement for CompactLogix 5370.
- Exit criteria: no internet path to 44818 / 2222, tag values equal the baseline, no CIP writes from non-engineering sources over an agreed observation period.
- Do **not**: assume a running controller is unaffected; rely on patching (no CVE was used); or run scans that write to production controllers.

### Recovery validation
Re-read every safety-relevant tag and compare to the baseline, test alarms end to end (field device to HMI to notification), run H1 over the following weeks, and keep tag-value backups on a schedule from now on.

## IOCs
Dragos published no hashes, IP addresses or domains in its public material; the full technical analysis is for Dragos customers. The table lists behaviour and protocol pivots. Full list in [iocs.csv](./iocs.csv).

| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| string | tcp/44818 | EtherNet/IP explicit messaging used by TURNTAG | high | Dragos via Industrial Cyber |
| string | udp/2222 | EtherNet/IP implicit I/O; Dragos says disable forwarding | high | Dragos via Industrial Cyber |
| string | pylogix | Open-source Python library TURNTAG is built on | high | Dragos via Industrial Cyber |
| string | CIP service 0x4D / 0x53 / 0x4E | Write Tag, Write Tag Fragmented, Read-Modify-Write in pylogix | high | pylogix 1.1.8 source |
| string | CIP service 0x55 on class 0x6B | pylogix GetTagList (tag enumeration) | high | pylogix 1.1.8 source |
| string | 37 13 2A 00 00 00 03 | pylogix default Forward Open: vendor 0x1337, serial 42, multiplier 3 | medium | pylogix 1.1.8 source |
| string | FA 00 48 69 4D 6F 6D 00 | pylogix ListIdentity sender context | medium | pylogix 1.1.8 source |
| string | 57 65 27 72 65 00 00 00 | pylogix first SendUnitData sender context | medium | pylogix 1.1.8 source |
| string | CompactLogix 5370 | Most affected family; no CIP Security support | high | SecurityWeek / Industrial Cyber |
| string | MicroLogix 1100 / 1400 | Wave 1 lockout targets | high | Dragos blog |
| string | EtherSploit/IP | Probable basis of the wave-1 tool (unconfirmed) | low | SecurityWeek |
| note | At least 21 operations, 2026-07-28 to 2026-07-31 | Wave 2 tempo | high | Dragos via SecurityWeek |
| note | About 97% of targets show a value-altering write | Wave 2 effect | high | Dragos blog |
| note | No CVE involved | Patching alone does not stop TURNTAG | high | Dragos via Industrial Cyber |

No CVE is involved, so there is no `kev.md`.

## Secondary findings
- **The American Reckoning:** the persona that released the July material is how Dragos got TURNTAG and its logs; a leak by a participant or rival became the defenders' best source. Treat such dumps as evidence only after verification, as Dragos did.
- **Unemployment portals in at least 17 US states:** a wave of attacks described as AI-assisted took several state unemployment systems offline from early December; the Labor Department inspector general opened a criminal investigation. No technical details are public yet (candidate for slot #35).
- **Dragos framing:** TURNTAG is low sophistication but fully operational; any LLM help did not add a new ICS capability. The lesson is scale and exposure, not novel tradecraft.

## Pedagogical anchors
- An unauthenticated engineering protocol on the internet is the vulnerability; there is no patch for a protocol doing what it was designed to do.
- Quiet manipulation beats loud lockout: wave 1 was noticed in hours, wave 2 only months later through a leak.
- Back up tag values, not only programs; a program compare will not show a changed setpoint.
- Library defaults are detections: pylogix leaves a fixed vendor ID, serial and sender context on a cleartext protocol.
- External Access on tags and CIP Security are controller-side controls; where hardware cannot do either, segmentation is the only control.

## What's in this folder
| File | Purpose | Link |
|---|---|---|
| README.md | This write-up | [README.md](./README.md) |
| kill_chain.svg | Two-lane kill chain: controller versus STRUVITE tooling | [kill_chain.svg](./kill_chain.svg) |
| iocs.csv | Protocol pivots, library fingerprints, notes | [iocs.csv](./iocs.csv) |
| sigma/ | Four rules (network, process, file, firewall) | [01](./sigma/01_ethernetip_connection_from_non_engineering_host.yml), [02](./sigma/02_python_process_opens_ethernetip_session.yml), [03](./sigma/03_pylogix_library_written_to_disk.yml), [04](./sigma/04_firewall_allows_internet_to_ethernetip.yml) |
| kql/ | Three Defender XDR / Sentinel queries | [k1](./kql/k1_ethernetip_sessions_by_process_and_device.kql), [k2](./kql/k2_internet_sourced_ethernetip_allowed_by_firewall.kql), [k3](./kql/k3_pylogix_install_and_tag_write_scripts.kql) |
| yara/ | pylogix tooling and capture rules | [yar](./yara/turntag_pylogix_tooling.yar) |
| suricata/ | EtherNet/IP exposure, pylogix fingerprints, CIP writes | [rules](./suricata/turntag_struvite_cip_tag_writes.rules) |
| hunts/ | Three PEAK hunts | [h1](./hunts/peak_h1_cip_tag_writes_from_unexpected_sources.md), [h2](./hunts/peak_h2_live_tag_values_vs_offline_baseline.md), [h3](./hunts/peak_h3_ethernetip_exposure_and_external_access_settings.md) |

## Sources
- [Dragos: TURNTAG ICS malware, what asset owners should look for and do](https://www.dragos.com/blog/turntag-ics-malware-struvite)
- [Dragos: STRUVITE threat group profile](https://www.dragos.com/threat/struvite)
- [Dragos: TURNTAG report landing page](https://hub.dragos.com/report/turntag-malware-targets-internet-exposed-plcs)
- [Industrial Cyber: Dragos links STRUVITE to TURNTAG](https://industrialcyber.co/industrial-cyber-attacks/dragos-links-struvite-hackers-to-turntag-malware-campaign-manipulating-exposed-industrial-controllers/)
- [SecurityWeek: 10th known ICS malware Turntag hit hundreds of PLCs](https://www.securityweek.com/10th-known-ics-malware-turntag-hit-hundreds-of-plcs/)
- [BleepingComputer: New TurnTag ICS malware changed settings in attacks on water utilities](https://www.bleepingcomputer.com/news/security/new-turntag-ics-malware-changed-settings-in-attacks-on-water-utilities/)
- [pylogix on PyPI (library source checked, release 1.1.8)](https://pypi.org/project/pylogix/)
- [Nextgov: State unemployment websites hit by AI-driven cyberattacks](https://www.nextgov.com/cybersecurity/2026/12/state-unemployment-websites-hit-ai-driven-cyberattacks/417703/)
