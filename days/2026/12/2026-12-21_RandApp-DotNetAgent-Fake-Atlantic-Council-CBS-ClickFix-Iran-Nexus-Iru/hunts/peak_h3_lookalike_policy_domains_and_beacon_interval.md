# PEAK hunt H3 - Lookalike policy and news domains, and C2 beacons with a 5 minute rhythm

> Limits: domains, the 300 second StartInterval and the random 60 to 120 second wait come from Iru reporting (2026-12-18). The gap range below is derived arithmetic, not an observed capture. Shared IP addresses alone are weak evidence. The fallback C2 names were unregistered when reported, so a future owner may be unrelated. Queries were not run on real telemetry.

## Prepare

**Hypothesis.** The campaign reuses a naming pattern: each lure or C2 domain names a policy institution, a news outlet or politics. DNS and proxy logs will show either the published names, new names with the same pattern, or a host that contacts one rare destination about every 5 minutes.

**ATT&CK.** T1583.001 (Acquire Infrastructure: Domains), T1071.001 (Web Protocols), T1008 (Fallback Channels).

**Data sources.**
- DNS resolver logs and proxy logs, back to 2026-07-05 if retained. The July infrastructure was registered on 2026-02-17.
- Defender XDR `DeviceNetworkEvents` and `DeviceEvents` (`kql/k2_randapp_lure_and_c2_network_contacts.kql`).
- Suricata sids 3181000001 to 3181000005. Sids 3181000003 and 3181000005 need cleartext or decrypted HTTP.

**Timing model.** macOS: launchd starts the agent every 300 seconds, and the agent waits 60 to 120 seconds before each poll. If each start makes one poll, gaps fall between 240 and 360 seconds with a mean near 300. If the process stays resident and loops, gaps of 60 to 120 seconds are also possible. Windows: the task runs every 5 minutes; no random wait is published.

## Execute

**Method.**
1. Run `kql/k2`. Handle `c2_domain` first, then `lure_domain`, then IP-only rows.
2. Search for new names with the same pattern. Extend the brand list with institutions your users deal with:

```kql
// Author: Jarmi
// Lookalike search: brand word present, registered domain not on the allowlist
let brands = dynamic(["atlanticcouncil", "cbsnews", "politicsurvey", "politicrand", "<add_partner_institution_name>"]);
let legit = @"(^|\.)(atlanticcouncil\.org|cbsnews\.com|<add_partner_legit_domain_regex>)$";
DeviceNetworkEvents
| where Timestamp > ago(30d) and isnotempty(RemoteUrl)
| extend HostName = tolower(extract(@"^(?:[A-Za-z]+:\/\/)?([^\/:?#]+)", 1, RemoteUrl))
| where HostName has_any (brands) or HostName matches regex @"atlanticcouncil|cbsnews|politicsurvey|politicrand"
| where not(HostName matches regex legit)
| summarize FirstSeen = min(Timestamp), Devices = dcount(DeviceName), Events = count() by HostName
| order by FirstSeen desc
```

3. Search for the rhythm without names. Keep rare destinations with a steady gap:

```kql
// Author: Jarmi
// Beacon search: median gap 240 to 360 seconds, rare destination
let events = DeviceNetworkEvents
    | where Timestamp > ago(3d) and ActionType in ("ConnectionSuccess", "ConnectionAttempt", "ConnectionFailed") and RemoteIPType == "Public"
    | project Timestamp, DeviceId, DeviceName, RemoteIP, RemoteUrl, Proc = InitiatingProcessFileName, ProcPath = InitiatingProcessFolderPath;
let rare = events | summarize Devices = dcount(DeviceId) by RemoteIP | where Devices <= 3;
events
| join kind=inner rare on RemoteIP
| sort by DeviceId asc, RemoteIP asc, ProcPath asc, Timestamp asc
| extend SameFlow = DeviceId == prev(DeviceId) and RemoteIP == prev(RemoteIP) and ProcPath == prev(ProcPath)
| extend Gap = iff(SameFlow, datetime_diff("second", Timestamp, prev(Timestamp)), long(null))
| where Gap > 5
| summarize Polls = count(), P10 = percentile(Gap, 10), P50 = percentile(Gap, 50), P90 = percentile(Gap, 90), Urls = make_set(RemoteUrl, 5)
    by DeviceName, RemoteIP, Proc, ProcPath
| where Polls >= 24 and P50 between (240 .. 360) and P10 >= 200 and P90 <= 420
| order by Polls desc
```

4. In proxy logs with URL and header detail, search for a request path that starts with `/edr/path` followed by `G`, `C`, `D` or `U`, for the cookie value `xyt`, and for paths under `/scf/api/`.
5. For each new lookalike name, check registration date, certificate transparency entries and hosting before you block or publish it.

## Act

**Expected benign.**
- The real sites `atlanticcouncil.org` and `cbsnews.com`, plus their mail tracking and content delivery hosts.
- Unrelated sites on the shared hosting and parking addresses `89.117.0[.]134` and `185.53.179[.]146`.
- Monitoring agents, mail clients and update checkers that poll every 5 minutes; they normally use well-known destinations and signed binaries.
- Security staff and mail or URL scanners that open the published indicators.

**Escalation.**
- Any query or connection to a C2 domain from an endpoint: isolate the device and run H2 on it. Fallback names count too, because only the malware or a researcher has a reason to query them.
- A visit to a lure domain: interview the user, run H1 for that user, and check both platforms.
- A steady 5 minute beacon from an unsigned binary in a user or `ProgramData` folder: treat as suspected compromise even if the destination is unknown.
- An IP-only match: keep as a lead until a domain, process or file supports it.

## Knowledge

Match allowlists on a dot boundary. The C2 name `politicrand[.]org` ends with the text `rand.org`, so a plain "ends with" allowlist for the real RAND site would hide the C2. Start interval and random wait add up differently in each design, so model the expected gap before you set beacon thresholds.
