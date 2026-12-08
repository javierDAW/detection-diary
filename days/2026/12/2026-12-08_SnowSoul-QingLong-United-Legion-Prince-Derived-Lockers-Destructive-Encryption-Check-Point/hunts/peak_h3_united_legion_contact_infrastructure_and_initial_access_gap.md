# PEAK hunt H3 - United Legion contact / leak infrastructure and the unpublished initial-access route

> Limits: derived from Check Point (2026-12-03), the Cyber Security News IOC table (2026-12-07) and the 360 community family profile (2025-09-08). Contact mailboxes, Discord handle, qTox IDs and the onion host (port 88) are published. Initial access is NOT described by any source, the lockers implement no data theft and no autonomous lateral movement, and Check Point does not describe shadow-copy deletion or service kills. Part 2 below is an ANALYST HYPOTHESIS, not a reported behaviour: it hunts the access routes most often seen in low-ransom, China-focused manual operations (exposed RDP, weak or reused passwords, newly created or re-enabled local accounts), guided by 360's remediation advice to use strong unique passwords and to check for new accounts and the Guest account. Treat every Part 2 hit as a lead to validate. Queries not run on real telemetry.

## Prepare

**Hypothesis.** (1) If staff, a negotiator or an insider interacted with the operation, then DNS, proxy, TLS or endpoint telemetry shows the onion label (via a tor2web gateway or a DNS leak), the mail2tor.co service, or the published mailboxes / qTox IDs typed into a command line or document. (2) Analyst hypothesis: because the lockers do not spread on their own, the operator was interactive on each encrypted host, most likely through remote logon with valid credentials (RDP or similar), possibly with a newly created or re-enabled local account, shortly before the first note was written.

**ATT&CK.** T1657 (Financial Theft); hypothesis-only: T1133 (External Remote Services), T1078 (Valid Accounts), T1110 (Brute Force), T1136.001 (Create Account: Local Account).

**Data sources.** Suricata (`suricata/snowsoul_qinglong_onion_leak_host_and_mail2tor_contact.rules`), DNS resolver logs, web proxy logs; Defender XDR `DeviceNetworkEvents` / `DeviceProcessEvents` (`kql/k3_snowsoul_qinglong_contact_strings_onion_and_mail_services.kql`), `DeviceLogonEvents`; Windows Security log (4624, 4625, 4720, 4722, 4732), TerminalServices-RemoteConnectionManager 1149, LocalSessionManager 21/25; perimeter firewall NAT logs for inbound TCP 3389.

**Scope window.** Part 1: since 2025-09-01. Part 2: 14 days before the earliest note timestamp on each affected host.

## Execute

1. Run `kql/k3` and the Suricata rules. Onion-label hits (sids 902730001-902730003) are high confidence; mail2tor.co hits (sids 902730004-902730005) only mean the shared service was used.
2. Grep resolver and proxy logs for the onion label and contact domains:

```bash
# Author: Jarmi
zgrep -hiE 'torpje7g4vkxiqgc473dro7onbpkgmryhj6jd67anwy5jh7jknsjuzid|mail2tor\.co' /var/log/dns/*.log* /var/log/squid/access.log* | sort | uniq -c | sort -rn | head -50
```

3. Hypothesis: remote logons before encryption. Anchor on the first SnowSoul.txt / qinglong.txt write per host (`sigma/02`) and look back:

```kql
// Author: Jarmi
// Analyst hypothesis (initial access not published): remote logons in the 14 days before the first note on each host
let notes = DeviceFileEvents
    | where Timestamp > ago(30d)
    | where FileName in~ ("SnowSoul.txt", "qinglong.txt")
    | summarize FirstNote = min(Timestamp) by DeviceId, DeviceName;
DeviceLogonEvents
| where Timestamp > ago(45d)
| where LogonType in ("RemoteInteractive", "Network")
| join kind=inner notes on DeviceId
| where Timestamp between ((FirstNote - 14d) .. FirstNote)
| summarize Success = countif(ActionType == "LogonSuccess"), Failed = countif(ActionType == "LogonFailed"),
            FirstLogon = min(Timestamp), LastLogon = max(Timestamp), Ips = make_set(RemoteIP, 20)
            by DeviceName, AccountDomain, AccountName, LogonType, FirstNote
| order by Failed desc, Success desc
```

4. Hypothesis: accounts created or enabled before encryption (Security log on the affected host, or offline EVTX via EvtxECmd):

```powershell
# Author: Jarmi
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4720, 4722, 4732; StartTime = (Get-Date).AddDays(-30) } |
  Select-Object TimeCreated, Id, @{ n = 'Msg'; e = { $_.Message.Split("`n")[0..12] -join ' ' } } | Format-List
Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet
```

   Flag a Guest account that is enabled, any local administrator created in the window, and successful 4624 type 10 logons from external IPs.
5. External exposure check: list hosts reachable on TCP 3389 from the internet (perimeter NAT rules, attack-surface inventory) and correlate with the affected set.

## Expected results

- Benign: no onion-label traffic; mail2tor.co absent or tied to a known privacy-conscious user; remote logons from known admin jump hosts with no failure bursts; no new local accounts.
- Malicious or worth escalation: onion-label lookups from victim staff hosts after the incident (negotiation), and on encrypted hosts a failure burst followed by a success from an external IP, or a new / re-enabled local account, within hours before the first note.

## False positives

- Security researchers and CTI staff browsing leak sites through gateways.
- Legitimate remote administration over RDP; password-spray noise against exposed RDP that never succeeded.

## Action on match

- Part 1: route contact attempts through the incident lead and legal counsel; preserve the communication; do not pay before key-recovery assessment (H2) and legal review - Check Point found no keyless decryptor and destructive flaws that may make paid decryption fail.
- Part 2: disable the account, reset credentials of every account that logged on to affected hosts, close internet-exposed RDP (VPN with MFA), disable Guest, and enforce unique strong local administrator passwords (LAPS). Publish the confirmed access route back to the community: it is the main gap in the public reporting.

## Knowledge

When a vendor report is silent on initial access, write the hunt as an explicit hypothesis, anchor it on a hard timestamp (the first note), and look backwards; do not import techniques from other families as if they were reported. Leak and contact infrastructure on Tor is invisible on the wire except where it leaks (DNS, gateways, typed strings), so hunt those leak points.
