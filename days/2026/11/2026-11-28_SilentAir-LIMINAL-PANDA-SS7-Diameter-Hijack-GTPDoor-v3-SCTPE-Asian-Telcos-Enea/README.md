---
date: 2026-11-28
title: "SilentAir and LIMINAL PANDA: SS7/Diameter hijacking from inside Asian mobile operators, with GTPDoor v3 and SCTPE"
clusters: ["SilentAir", "LIMINAL PANDA"]
cluster_country: "China-nexus (low confidence for SilentAir; LIMINAL PANDA China-nexus per CrowdStrike)"
techniques_enterprise: [T1095, T1573.001, T1040, T1070.004, T1070.006, T1021.004, T1111, T1090]
techniques_ics: []
platforms: [linux, network-edge]
sectors: [telecommunications, government]
category: espionage
---

# SilentAir and LIMINAL PANDA: SS7/Diameter hijacking from inside Asian mobile operators, with GTPDoor v3 and SCTPE

## TL;DR
On 2026-11-11 the Enea Threat Intelligence Unit published "The Enemy Within", describing **SilentAir**, a newly named state-level actor that sends malicious SS7 and Diameter messages from inside compromised mobile operator networks to divert calls and SMS (including 2FA codes) of selected subscribers, mainly in Taiwan, with sources in at least six Asian countries and a dozen more countries and territories targeted. The same report details the Linux implants **GTPDoor v3** (C2 hidden in GTP-U after the TEID, captured through libpcap) and **SCTPE** (injects signalling into an existing SCTP association) of **LIMINAL PANDA**, a China-nexus telco intruder present in at least 5-10 operators. Activity dates to early 2025 at the latest. Today matters because this is the "signalling from the inside" model: roaming firewalls at the IPX edge do not see it, and Enea published no network IOCs, so detection has to be behavioural.

## Attribution and confidence
- **Cluster:** SilentAir (Enea's name; no other aliases published). Related but separate cluster: LIMINAL PANDA (CrowdStrike, Nov 2024; Unit 42 tracks overlapping activity as CL-STA-0969).
- **Vendor / date:** Enea Threat Intelligence Unit, 2026-11-11 (Key Takeaways added 2026-11-12). Secondary coverage: Risky Bulletin 2026-11-13, Helix Threat Watch 2026-11-13.
- **Confidence:** SilentAir is state-level: **high**. SilentAir aligned with China-nexus operations: **low**. SilentAir equals or cooperates with LIMINAL PANDA: **possible but unconfirmed**. Overall attribution to a country: **low**. The Risky Bulletin headline says "Chinese APT"; Enea's own wording is weaker, so this repo follows Enea.

| Signal | Supports China-nexus | Limits |
|---|---|---|
| Non-silent activity follows a UTC+8 workday starting about 09:00, almost none at weekends or China holidays | Yes, working pattern | UTC+8 also covers Taiwan, Singapore, Philippines, Western Australia |
| Target set: Taiwan primary, VIPs | Yes, plausible tasking | Taiwan is also a target of many other clusters |
| Same networks as LIMINAL PANDA | Weak | Enea cannot confirm cooperation |
| Brandefense: LIMINAL PANDA partly works for a regional MSS bureau | Moderate (that report, not SilentAir) | Applies to LIMINAL PANDA only |

**Genealogy with previous repo cases:** [2026-07-18 STA1/STA2 SS7 and Diameter surveillance](../../07/2026-07-18_STA1-STA2-SS7-Diameter-Telecom-Signaling-Surveillance/README.md) covers surveillance-vendor abuse of roaming interconnects (Citizen Lab). SilentAir differs: its mix is interception-heavy and it operates from within operator networks. [2026-05-22 RedLamassu/JFMBackdoor](../../05/2026-05-22_RedLamassu-JFMBackdoor-Showboat-Telecom/README.md) is another China-nexus telco intrusion case.

## Kill chain — summary table
| Stage | MITRE | Detail |
|---|---|---|
| Foothold in operator network | not published | Initial access vector NOT published; Linux hosts on signalling/core segments |
| GTPDoor v3 implant | T1095, T1573.001, T1040 | C2 in GTP-U (UDP/2152) after the TEID, libpcap capture, XOR key |
| Covert tunnels | T1095, T1090 | Half of tunnels last under 21 minutes; very few exceed 24 hours |
| Operator commands | T1021.004, T1070.004, T1070.006 | Modified SGSNemu tunnels, EchoBackdoor lateral movement, SSH, deletion, timestomping |
| SCTPE injection | T1095 | Injects SS7/Diameter into an existing SCTP association, 5 s response window |
| Malicious UpdateLocation | T1111 | Diverts calls and SMS of selected subscribers; 2FA codes seen afterwards |
| Harvesting, location, silent SMS | T1111 (context) | SRI-SM, RestoreData, SendAuthenticationInfo, AIR; ATI and IDR; MO-FSM bursts |

![SilentAir and LIMINAL PANDA kill chain](./kill_chain.svg)

The left lane is the operator network (implants and signalling abuse); the right lane is actor context, victimology, the attack mix and disruption status. Red stages are the three detection anchors: GTP-U flows to hosts outside the UPF inventory, foreign-origin UpdateLocation for home subscribers, and silent SMS bursts around midnight UTC+8.

## Stage-by-stage detail
### 1. Foothold inside the operator network
Enea does not publish how the operators were breached. LIMINAL PANDA is reported in at least 5-10 mobile operators (possibly several dozen) with emphasis on Asia, Africa and Latin America, and several hundred covert C2 attempts were observed. Treat the foothold as an unknown and assume Linux hosts on signalling, GTP and management segments.

### 2. GTPDoor v3
Unix implant, evolved from v1/v2 (first reported by HaxRob in February 2024, GTP-C). v3 moves C2 to **GTP-U**, places the payload deep inside the packet after the TEID, keeps the same default XOR key (changeable), drops the v2 ACL feature and uses **libpcap** instead of a raw socket, which Enea suggests avoids netstat/lsof visibility. It is deployed mainly as a backup when SSH or other control is unavailable. Enea saw GTPDoor on GTP-C in several customer operators from Q1 2026 (blocked by its firewall).
```text
Protocol fact: GTP-U = UDP/2152, G-PDU message type 0xFF
Not published: implant ports, file paths, strings, persistence
```
MITRE: T1095 Non-Application Layer Protocol; T1573.001 Symmetric Cryptography (XOR is obfuscation, mapped for lack of a closer ID); T1040 Network Sniffing.

### 3. Covert C2 tunnels
Typical sequence: prepare the tool environment, start exfiltration and C2 over a GTP-U tunnel, then terminate tunnel and malware. Half of the tunnels last under 21 minutes, very few exceed 24 hours; early in an infection attempts are frequent, later gaps grow. GTP-U volume is orders of magnitude above GTP-C, which makes it a good hiding place. MITRE: T1095, T1090.

### 4. Operator commands
Start/stop comms and exfiltration tunnels (modified SGSNemu), lateral movement through EchoBackdoor encapsulation, launching processes including SSH, process health checks, and hiding activity through file and directory deletion and timestomping. MITRE: T1021.004, T1070.004, T1070.006.

### 5. SCTPE (SIGweaver)
Linux binary trojan whose user-level process injects SS7/Diameter into an existing SCTP connection, with a 5-second response window and a cache of TCAP transaction IDs / Diameter End2EndIDs (per the report summary). Enea notes SCTPE alone cannot explain SilentAir's responses to externally initiated transactions, so SilentAir probably has other tooling that was not analysed. CrowdStrike links SCTPE to LIMINAL PANDA with moderate confidence.

### 6. Malicious UpdateLocation
SS7 UpdateLocation and Diameter Update-Location-Request divert the calls and SMS of selected subscribers; 2FA codes were seen right after interception. SilentAir answers correctly to transactions it initiated and inserts itself into later externally initiated ones. Infected networks were ignored, aborted at the end or acknowledged at the end. MITRE: T1111 Multi-Factor Authentication Interception.

### 7. Harvesting, location and silent SMS
Harvesting: SRI-SM, RestoreData, SendAuthenticationInfo and Diameter AIR. Location: AnyTimeInterrogation and Insert-Subscriber-Data-Request (0.22% of its traffic). Silent SMS: MO-FSM to an interim SMSC (usually Southeast Asian, sometimes Taiwanese), by day for Southeast Asian targets and around midnight for Taiwanese ones, with generic English motivational or promotional text. Attack mix, SilentAir: 7.21% harvesting, 18.30% interception, 0.22% location, 74.27% other; a typical surveillance company: 61.89% / 2.07% / 30.90% / 5.13%.

> Source quality note: the readable text of the Enea report covered about 55% verbatim; operation names, the attack mix, the SCTPE detail and the two MD5 hashes come from a summary of the remainder and must be re-validated on the original page.

## Detection strategy
### Telemetry that matters
- **Signalling:** STP/DEA/HSS/HLR logs and any signalling firewall (SS7 MAP, Diameter S6a/S6d), TCAP transaction logs, SMSC CDRs including MO-FSM.
- **Linux nodes:** auditd (`socket` syscall with AF_PACKET, `execve`, file deletion), Sysmon for Linux if deployed, EDR process and network events (`DeviceProcessEvents`, `DeviceNetworkEvents`), `Syslog`.
- **Network:** GTP-U flow records (UDP/2152) from the packet core, Suricata or Zeek on mirror ports, SCTP association inventory.

### Detection coverage
| Engine | File | Logic |
|---|---|---|
| Sigma | [01_linux_known_gtpdoor_sctpe_md5_hash.yml](./sigma/01_linux_known_gtpdoor_sctpe_md5_hash.yml) | Known MD5 of GTPDoor v3 and SCTPE (low confidence, re-validate) |
| Sigma | [02_linux_auditd_afpacket_socket_by_non_capture_tool.yml](./sigma/02_linux_auditd_afpacket_socket_by_non_capture_tool.yml) | AF_PACKET socket opened by a non-capture tool (libpcap implant trait) |
| Sigma | [03_linux_timestomp_and_log_deletion_on_signalling_node.yml](./sigma/03_linux_timestomp_and_log_deletion_on_signalling_node.yml) | Timestomping and log deletion on signalling nodes |
| Sigma | [04_linux_ssh_spawned_from_unexpected_parent_on_telco_node.yml](./sigma/04_linux_ssh_spawned_from_unexpected_parent_on_telco_node.yml) | ssh launched from /tmp, /dev/shm or /var/tmp parents |
| KQL | [k1_ss7_diameter_updatelocation_from_foreign_origin_for_home_subscribers.kql](./kql/k1_ss7_diameter_updatelocation_from_foreign_origin_for_home_subscribers.kql) | Foreign-origin UL/ULR for home subscribers, joined to SMS delivery |
| KQL | [k2_silent_sms_mo_fsm_bursts_to_interim_smsc_by_hour_utc8.kql](./kql/k2_silent_sms_mo_fsm_bursts_to_interim_smsc_by_hour_utc8.kql) | MO-FSM bursts by hour in UTC+8 |
| KQL | [k3_gtp_u_flows_to_non_upf_hosts_and_short_tunnels.kql](./kql/k3_gtp_u_flows_to_non_upf_hosts_and_short_tunnels.kql) | GTP-U flows to non-inventory hosts, tunnel-duration profile |
| YARA | [silentair_gtpdoor_v3_hunting.yar](./yara/silentair_gtpdoor_v3_hunting.yar) | Two hunting rules: libpcap/GTP-U ELF; SGSNemu build on non-core hosts |
| Suricata | [silentair_signalling_gtpu_diameter.rules](./suricata/silentair_signalling_gtpu_diameter.rules) | sids 9196001-9196004: GTP-U from unknown peers; Diameter ULR/AIR/IDR over TCP/3868 from unknown peers |

All rules are hunting-grade or policy rules: Enea published no strings, paths, ports or network IOCs, so nothing here is a signature of the implant beyond the two hashes. Suricata cannot inspect SCTP, the common Diameter transport.

### Threat hunting hypotheses
- **H1:** Malicious UpdateLocation/ULR followed by OTP SMS for the same subscriber exists in the signalling logs, from an origin that is not a roaming partner. [peak_h1](./hunts/peak_h1_malicious_updatelocation_interception_with_2fa_followup.md)
- **H2:** Silent SMS bursts to an interim SMSC peak around midnight UTC+8 and cluster on a few subscribers. [peak_h2](./hunts/peak_h2_silent_sms_bursts_utc8_midnight_pattern.md)
- **H3:** GTP-U tunnels to or from hosts outside the UPF inventory, repeating short tunnels under 21 minutes, driven by a libpcap process. [peak_h3](./hunts/peak_h3_gtpu_c2_tunnels_on_signalling_and_core_nodes.md)

## Incident response playbook
### First 60 minutes (triage)
1. Freeze changes on signalling and core Linux nodes; do not reboot (memory holds the libpcap capture and XOR key).
2. Pull 24 h of signalling logs for subscribers in the VIP list and run H1/H2 queries.
3. List processes with AF_PACKET sockets on every signalling/core host and compare with the approved capture tooling.
4. Export GTP-U flow records and compare peers against the UPF/GGSN inventory.
5. Hash all executables in non-standard paths and compare with the two MD5s (treat a miss as inconclusive).
6. Notify the signalling-firewall owner and the national CSIRT / regulator per your obligations.

### Artifacts to collect
| Artifact | Path | Tool | Why |
|---|---|---|---|
| Process list with sockets | `/proc/*/fd`, `/proc/net/packet` | `ss -0 -p`, `lsof`, velociraptor | AF_PACKET holders hidden from netstat |
| Process memory | live memory | LiME / AVML | XOR key, command buffer |
| auditd logs | `/var/log/audit/` | `ausearch` | socket, execve, unlink events |
| Shell and SSH artefacts | `~/.ssh`, `/var/log/auth.log` | grep / velociraptor | SSH launched by the implant |
| Signalling logs | STP/HSS/SMSC storage | vendor export | UL/ULR, SRI-SM, MO-FSM history |
| GTP-U flow records | packet core exporters | nfdump / vendor | Tunnel durations and peers |

### IR queries and commands
```bash
# Processes holding AF_PACKET sockets (libpcap implants), compare with approved capture tools
ss -0 -p 2>/dev/null | grep -v -E 'tcpdump|tshark|dumpcap|suricata|zeek|snort'
# Files with timestamps older than their inode change time (possible timestomping), top 50 in /usr and /tmp
find /usr /tmp /var/tmp /dev/shm -xdev -type f -printf '%C@ %T@ %p\n' 2>/dev/null | awk '$1-$2>86400{print $3}' | head -50
# Known hashes (low confidence)
find / -xdev -type f -size -20M -exec md5sum {} + 2>/dev/null | grep -E '35f0d4d0c5519a2957338e448fce53bc|da35d98c9a22e8ede93595d21fe7e63e'
```
```kql
DeviceNetworkEvents
| where RemotePort == 2152 or LocalPort == 2152
| summarize flows=count(), peers=dcount(RemoteIP) by DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath
```

### Containment, eradication, recovery
- **Exit criteria:** no unapproved AF_PACKET holders, no GTP-U peers outside inventory for 14 days, signalling anomalies for VIP subscribers at baseline, credentials and SSH keys on affected nodes rotated.
- **Do NOT:** wipe nodes before memory capture, block GTP-U wholesale on the packet core, or treat a clean hash search as proof of absence.
- Deploy a signalling firewall covering SS7, Diameter and GTP together and treat the IPX interface as untrusted (Enea recommendation); add detections for UL/ULR diversions, SRI-SM, RestoreData, SendAuthenticationInfo, AIR and silent SMS bursts on internal interfaces too.

### Recovery validation
Re-run H1-H3 for 14 days, confirm VIP subscribers show no unexplained location updates, and confirm that the signalling firewall now logs internal-origin messages.

## IOCs
| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| md5 | 35f0d4d0c5519a2957338e448fce53bc | GTPDoor v3 (via report summary, re-validate) | low | Enea 2026-11-11 |
| md5 | da35d98c9a22e8ede93595d21fe7e63e | SCTPE / SIGweaver (via report summary, re-validate) | low | Enea 2026-11-11 |
| string | GTPDoor | Implant family, v3 over GTP-U | high | Enea |
| string | SCTPE | Signalling injection trojan | high | Enea |
| string | SGSNemu | Modified build for exfiltration tunnels | medium | Enea |
| string | EchoBackdoor | Lateral movement encapsulation | medium | Enea |
| note | UDP/2152 | Standard GTP-U port, implant ports not published | medium | Enea |

No IPs, domains, global titles, point codes or paths were published; full list in [iocs.csv](./iocs.csv). No CVE is involved, so there is no KEV cross-reference for this case.

## Secondary findings
- **Attack mix as a classifier:** SilentAir is 18.30% interception versus 2.07% for a typical surveillance vendor, which is a quick way to separate hijack-style actors from tracking-style ones in your own signalling baselines.
- **GTP-C versus GTP-U:** earlier GTPDoor versions were visible to GTP firewalls on the control plane; v3 moved to the user plane where volume is orders of magnitude higher. POST Luxembourg published on GTP-C GTPDoor in July 2026.
- **Headline versus evidence:** coverage says "Chinese APT" while the primary report rates China-nexus alignment of SilentAir as low confidence; cite the primary.

## Pedagogical anchors
- Roaming firewalls protect the edge; an actor inside the core sends signalling that looks domestic. Monitor internal-origin SS7/Diameter too.
- A libpcap implant is invisible to netstat but not to AF_PACKET enumeration and auditd.
- Absence of published IOCs forces behavioural hunting: define baselines (tunnel duration, silent SMS hourly profile, peer inventory) before an incident.
- Quote confidence exactly: "state-level: high" and "China-nexus: low" are different claims.

## What's in this folder
| File | Purpose | Link |
|---|---|---|
| kill_chain.svg | Two-lane kill chain diagram (template A). | [kill_chain.svg](./kill_chain.svg) |
| sigma/ | Four Linux hunting rules. | [sigma/](./sigma/) |
| kql/ | Three KQL hunts for signalling and GTP-U telemetry. | [kql/](./kql/) |
| yara/ | Two hunting-grade YARA rules. | [yara/](./yara/) |
| suricata/ | Four policy rules for GTP-U and Diameter. | [suricata/](./suricata/) |
| hunts/ | Three PEAK hunts. | [hunts/](./hunts/) |
| iocs.csv | Indicators and notes. | [iocs.csv](./iocs.csv) |

## Sources
- [Enea: The Enemy Within. Tracking LIMINAL PANDA and SilentAir through Mobile Networks](https://www.enea.com/insights/the-enemy-within-tracking-liminal-panda-and-silentair-through-mobile-networks/)
- [Risky Bulletin: Chinese APT uses SS7, Diameter attacks to spy on targets](https://news.risky.biz/risky-bulletin-chinese-apt-uses-ss7-diameter-attacks-to-spy-on-targets/)
- [Helix Threat Watch: SilentAir Asian telecom SS7/Diameter signaling compromise](https://helix.ml/threat-watch/i/silentair-asian-telecom-ss7-diameter-signaling-compromise-state-linked-actor-hijacked-mobile-networks-to-intercept-sms-2)
- [Citizen Lab: Bad Connection, uncovering global telecom exploitation by covert surveillance actors](https://citizenlab.ca/research/uncovering-global-telecom-exploitation-by-covert-surveillance-actors/)
