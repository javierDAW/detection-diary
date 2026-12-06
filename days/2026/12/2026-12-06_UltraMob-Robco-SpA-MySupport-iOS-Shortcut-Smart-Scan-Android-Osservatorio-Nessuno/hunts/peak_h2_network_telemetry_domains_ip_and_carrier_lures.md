# PEAK hunt H2 - Network telemetry for UltraMob infrastructure and Italian carrier-themed lures

> Limits: indicators from Osservatorio Nessuno (2026-11-30). Phones on mobile data never cross corporate sensors; this hunt only sees corporate / guest Wi-Fi, VPN, tethered laptops and links opened on PCs. The infrastructure IP is Aruba shared hosting and can be reassigned. The report does not state the delivery channel for lure links (SMS, messaging app or email). Commands and queries were not run against real telemetry.

## Prepare

**Hypothesis.** A user received an UltraMob lure (carrier support page cloning Very Mobile, TIM, Vodafone, WindTre, Lyca Mobile or Kena Mobile; an Istituto Ortopedico Rizzoli medical-records page; a Lotto Italia / Amazon gift-card page) and opened it from a corporate network, or an infected phone on corporate Wi-Fi is beaconing to the C2 (`support-connect.mobassistance[.]com/v1/checkUpdate`, `wss://support.mobassistance[.]com/socket-connection`) or uploading to MinIO on port 32004.

**ATT&CK (Mobile).** T1660 (Phishing), T1437.001 (Application Layer Protocol: Web Protocols), T1646 (Exfiltration Over C2 Channel).

**Data sources.** DNS resolver logs, proxy / SWG logs, firewall (CommonSecurityLog), Defender XDR DeviceNetworkEvents, Defender for Office 365 EmailUrlInfo / UrlClickEvents, Wi-Fi controller DHCP leases (to map an IP back to a phone MAC / hostname). Detection content: `../sigma/01_*.yml`, `../sigma/02_*.yml`, `../sigma/03_*.yml`, `../kql/k1_*.kql`, `../kql/k2_*.kql`, `../suricata/ultramob_network_iocs.rules`.

## Execute

1. Run `kql/k1` (30 days) for domain suffixes `supportassistances.com`, `mobassistance.com`, `robcospa.com`, the Firebase bucket host `dmapkcrashrepo.firebasestorage.app`, IP `80.211.135.203` and port 32004.
2. Run `kql/k2` (60 days) for lure URLs in mail and clicks; group by lure subdomain to see which brand was used against the organisation.
3. Sweep raw resolver logs where no SIEM parser exists:

```bash
# Author: Jarmi
zgrep -hiE '(^|[ .])(supportassistances|mobassistance|robcospa)\.com|dmapkcrashrepo\.firebasestorage\.app' /var/log/dns/*.log* \
  | awk '{print $1, $2, $0}' | sort | uniq -c | sort -rn | head -50
zgrep -h '80\.211\.135\.203' /var/log/firewall/*.log* | grep -E 'dpt=32004|:32004' | head -50
```

4. Map any internal source IP to a device via DHCP / Wi-Fi controller logs for the hit time, and identify the owner:

```kql
// Author: Jarmi
DeviceNetworkInfo
| where Timestamp > ago(30d)
| mv-expand IPAddresses
| where tostring(IPAddresses.IPAddress) == "<internal_ip_from_hit>"
| project Timestamp, DeviceName, MacAddress, NetworkAdapterName
```

5. Generic carrier-lure hunt beyond the known domains (low confidence): newly seen domains containing Italian carrier brand tokens together with "support" / "assistenza" in DNS logs over the last 30 days, then compare against the carriers' real domains.

## Act with Knowledge

**Expected benign results.** Security tooling and threat-intel enrichment resolving the domains; business contact with Robco SpA (robcospa.com only); the real carrier domains in the generic lure hunt.

**Escalation criteria.** Any C2 hit (mobassistance.com, or port 32004 to 80.211.135.203) from an internal IP: identify the phone and run H1 on it, then H3. A click on a lure URL: contact the user, ask whether "Smart Scan" was installed or a Shortcut was added, and run H1.

**Output.** Hit table (time, source IP, device / owner, domain family, action), plus blocks of the domain suffixes and IP on resolver and egress firewall, recorded with first_seen / last_seen.
