# PEAK hunt H3 - EtherNet/IP exposure and tag External Access settings (TURNTAG / STRUVITE)

> Limits: STRUVITE chooses controllers by internet exposure (Dragos, 2026-12-09). This hunt measures exposure and the controller-side controls Dragos recommends (External Access, CIP Security). Scanning must be limited to your own address space and run from an approved host; it was not run for this case.

## Prepare

**Hypothesis.** Some controllers are reachable from the internet or from broad internal networks on TCP 44818 or UDP/TCP 2222, often through a forwarded port on a cellular router, and their safety-relevant tags allow writes from the network.

**ATT&CK.** ICS T0883 (Internet Accessible Device), ICS T0886 (Remote Services), ICS T0855 (Unauthorized Command Message).

**Data sources.** External attack-surface data for your public ranges, firewall and router NAT tables, `../kql/k2_internet_sourced_ethernetip_allowed_by_firewall.kql`, `../sigma/04_firewall_allows_internet_to_ethernetip.yml`, Studio 5000 project files for External Access and CIP Security status.

**Baseline.** Inventory of controllers with model and firmware (CompactLogix 5370 cannot use CIP Security; 5380 and ControlLogix 5580 can with supported firmware).

## Execute

1. From an approved external vantage point, check your own public ranges for EtherNet/IP:

```bash
# Author: Jarmi -- own address space only
nmap -Pn -sT -p 44818,2222 --open -oG enip_tcp.gnmap <your_public_ranges>
nmap -Pn -sU -p 44818,2222 --open --script enip-info -oN enip_udp.txt <your_public_ranges>
```

2. Review every cellular router and firewall for port forwards or 1:1 NAT to controllers.
3. For each controller project, list tags with External Access = Read/Write and compare with the tags that really need network writes.
4. Record CIP Security status per controller and list 5370-family units that need segmentation first.

## Act with Knowledge

**Expected benign results.** None on the internet. Internally, engineering and HMI subnets reaching controllers.

**Escalation criteria.** Any internet-reachable controller is an urgent finding; close it and run H1 and H2 for that controller from 2026-07-26 onward.

**Output.** Closed exposures, External Access set to Read Only or None where writes are not needed, a CIP Security rollout list, and a segmentation plan for 5370 units.
