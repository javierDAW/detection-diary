# PEAK hunt H2 - Network and email: password-protected RAR lures, staging URLs and BADNEWS beacon periodicity (~2.5 s / ~3.5 s)

> Limits: based on Group-IB "Patchwork Exposed" (2026-12-03) and The Hacker News (2026-12-07). Domains and IPs were valid at publication and age quickly; re-validate (passive DNS, WHOIS, certificate history) before blocking. No user agent, JA3/JA4 or certificate fingerprints are published, so the TLS side relies on SNI and timing. Queries were not executed against a live tenant.

## Prepare

**Hypothesis.** Users received a spear-phishing email from a compromised legitimate mailbox carrying (or linking to) a password-protected RAR whose password is in the body; the RAR holds one LNK named like the decoy (Ufone_annual_2026, ZONG, Advisory_2026, ICASSE2026, AIRMed26, Suspention, P26SPF211985, Bank_Requisition, FAKE_CAPTCHA, 84578, Report_2026, Application_Form, PICT). After execution, the host fetched the decoy and payloads from staging domains (pakonline.org, pakcop.org, pksecure.org, paksecure.org, cas-edu.org and others, URL shape `/download/fetch/list<N>/<digits>/view/<guid>`) and BADNEWS now POSTs over HTTPS to secscience.org, graypark.org, metaslate.org, techmomentum.org, techoption.org or webmajic.org (Protego: wtechnote.org) in two loops: `uid=` every ~2.5 s and `cuud=` / `couth=` every ~3.5 s, after public-IP / geolocation lookups (myexternalip.com, api.iplocation.net; other builds api.ipify.org, ip2c.org).

**ATT&CK.** T1566.001, T1566.002, T1204.001, T1204.002, T1105, T1071.001, T1090 (GoProxy root certificate + system proxy on port 8080 after victim selection), T1553.004.

**Data sources.** Defender for Office 365 (EmailEvents, EmailAttachmentInfo, EmailUrlInfo, UrlClickEvents), mail gateway logs (encrypted-archive verdicts), DNS resolver logs, proxy / NGFW logs, Zeek conn.log / ssl.log, Suricata eve.json, Defender XDR DeviceNetworkEvents.

**Linked content.** `../kql/k1_patchwork_network_sweep_c2_staging_domains_and_ips.kql`, `../kql/k3_patchwork_rar_lnk_lures_and_staging_urls_in_email.kql`, `../suricata/patchwork_badnews_network_iocs.rules`, `../iocs.csv`.

## Execute

1. Email: run `k3_...kql` (lure names, staging URLs, low-confidence "RAR + password" heuristic). Gateways usually flag encrypted archives as unscannable; pull that verdict list for the last 90 days and intersect with Pakistan / China / Sri Lanka facing business units.

2. Network sweep: run `k1_...kql` and the Suricata set over the same window. Prioritise SNI / DNS hits for the eight beacon / C2 domains.

3. Periodicity (works without IOCs and survives domain rotation). In Zeek conn.log, find internal hosts making many short HTTPS sessions to one external host with a ~2.5 s or ~3.5 s median gap:

```bash
# Author: Jarmi
# Zeek conn.log (TSV): ts id.orig_h id.resp_h id.resp_p ... ; one-hour slices keep memory low
zcat conn.*.log.gz | zeek-cut ts id.orig_h id.resp_h id.resp_p | awk '$4==443' | sort -k2,2 -k3,3 -k1,1n |
awk '{k=$2" "$3; if(k==pk){d=$1-pt; if(d>0 && d<10){n[k]++; s[k]+=d}} pk=k; pt=$1}
     END{for(k in n) if(n[k]>500){m=s[k]/n[k]; if((m>2.0&&m<3.0)||(m>3.0&&m<4.0)) printf "%s mean_gap=%.2f n=%d\n",k,m,n[k]}}'
```

```kql
// Author: Jarmi
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where RemotePort == 443 and ActionType == "ConnectionSuccess"
| where InitiatingProcessFolderPath has_any (@"\Users\Public\", @"\Windows\Tasks\")
| order by DeviceId, RemoteIP, Timestamp asc
| extend Gap = datetime_diff('millisecond', Timestamp, prev(Timestamp)) / 1000.0
| where prev(DeviceId) == DeviceId and prev(RemoteIP) == RemoteIP
| summarize Sessions = count(), MedianGap = percentile(Gap, 50) by DeviceName, RemoteIP, RemoteUrl, InitiatingProcessFileName
| where Sessions > 200 and MedianGap between (2.0 .. 4.0)
```

4. Post-selection signals: a host where a new root certificate appears (GoProxy-issued) and the WinINET proxy is switched to a local port 8080:

```powershell
# Author: Jarmi
Get-ChildItem Cert:\LocalMachine\Root, Cert:\CurrentUser\Root | Where-Object { $_.Subject -match 'GoProxy' -or $_.Issuer -match 'GoProxy' } |
  Select-Object PSParentPath, Subject, Issuer, NotBefore, Thumbprint
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' | Select-Object ProxyEnable, ProxyServer
netsh winhttp show proxy
```

5. Infrastructure pivot (analyst workstation, not from the victim): resolve the staging and C2 domains in passive DNS, check whether they still point to the ten published IPs and list sibling domains on the same IPs; the `gov-pksupport.org` subdomains (fia., mail., nr3c., pieas., suparco.) show the impersonated Pakistani bodies.

## Expected benign

- Security tooling, sandboxes and TI enrichment resolving the domains.
- myexternalip.com / api.ipify.org / ip2c.org lookups from browsers, VPN clients and scripts (benign unless the process runs from `C:\Users\Public` or `C:\Windows\Tasks`).
- Periodic ~3 s HTTPS from EDR, chat clients or telemetry agents: exclude by signed process path under Program Files.
- Encrypted archives sent by partners for confidentiality (the password-in-body pattern alone is not malicious).

## Escalation

- SNI / DNS hit for a C2 domain, or periodicity match from a process in a staging folder: escalate to IR, run H1 on the host, preserve memory.
- Staging URL click without C2 traffic: treat as attempted compromise, collect the RAR (password from the email body) for detonation in an isolated lab, and reset the user's session.
- Notify the organisation whose mailbox sent the lure (compromised sender).

## Act with Knowledge

**Outcome criteria.** Negative: no hits on the domain / IP set, no lure names, and no 2.5 / 3.5 s HTTPS periodicity from staging-folder processes over 30 days. Positive: incident opened; new domains from periodicity or passive DNS added to `iocs.csv` with first_seen; Suricata sids 9026700001 / 9026700002 kept in blocking mode after re-validation.

**Hardening follow-up.** Quarantine password-protected archives that contain `.lnk` at the gateway (or strip them); block LNK execution from archive temp folders; enforce TLS inspection or DNS logging on egress for high-risk business units.
