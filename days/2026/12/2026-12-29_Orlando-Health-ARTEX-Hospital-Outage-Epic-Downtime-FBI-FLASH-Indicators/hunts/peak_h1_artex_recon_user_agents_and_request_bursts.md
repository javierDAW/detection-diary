# PEAK hunt H1 - ARTEX recon user agents and high-rate request bursts

> Limits: derived from the Unit 42 note (2026-12-15), the FBI FLASH-20261113-001 (2026-11-13) and the FBI PSA I-120526 (2026-12-05). Orlando Health has published no technical indicators, so this hunt looks for ARTEX-class activity in your own logs; it does not detect or reconstruct the Orlando Health intrusion. The published strings are easy to change. Thresholds are assumptions. Queries were not run on real telemetry.

## Prepare

**Hypothesis.** An operator points an ARTEX agent at our internet-facing applications. The recon stage leaves requests with a published user agent (`artex-recon`, `spa-api-recon`, `artex-auth-pentest`), or, if the string was changed, a burst from one source that touches many paths in a few minutes with a high share of errors.

**ATT&CK.** T1595 (Active Scanning), T1190 (Exploit Public-Facing Application).

**Data sources.**
- IIS logs in Sentinel `W3CIISLog` (`kql/k1_artex_network_indicators_and_user_agents.kql`, query B).
- nginx, Apache, reverse proxy and WAF logs with the full User-Agent (`sigma/01_artex_user_agent_in_web_or_proxy_logs.yml`).
- Suricata sids 3189000001 to 3189000004 where HTTP is visible in cleartext.
- Exported logs and memory dumps (`yara/artex_user_agent_strings.yar`).

**Scope window.** The last 30 days first. Extend back to July 2026, when the framework was published, as far as retention allows. Include peripheral and vendor-facing applications, not only the main portal.

## Execute

**Method.**
1. Run `kql/k1` query B and review `artex_string` rows. Treat `generic_library` rows as context only.
2. Search logs that are not in the SIEM:

```bash
# Author: Jarmi
# zgrep also reads rotated .gz files
zgrep -hiE 'artex-recon|spa-api-recon|artex-auth-pentest' /var/log/nginx/access.log* /var/log/apache2/access.log* 2>/dev/null | head -200
```

3. Search for the behavior without the strings:

```kql
// Author: Jarmi
// Low confidence: one source, many distinct paths and mostly errors in five minutes. Thresholds are assumptions
W3CIISLog
| where TimeGenerated > ago(7d)
| summarize Requests = count(), Paths = dcount(csUriStem), Errors = countif(toint(scStatus) >= 400), Agents = make_set(csUserAgent, 5), PathSample = make_set(csUriStem, 20)
    by cIP, Computer, sSiteName, WindowStart = bin(TimeGenerated, 5m)
| extend ErrorShare = round(1.0 * Errors / Requests, 2)
| where Requests >= 300 and Paths >= 100 and ErrorShare >= 0.5
| order by Requests desc
```

4. For each source, list the requests that did NOT fail. The successful ones after the burst matter most: API schemas, login endpoints, SAML endpoints, admin interfaces such as Kudu or SCM.

```kql
// Author: Jarmi
// Set the source address from the lead
let sourceIp = "<source_ip_from_lead>";
W3CIISLog
| where TimeGenerated > ago(30d) and cIP == sourceIp
| where toint(scStatus) < 400
| summarize Requests = count(), First = min(TimeGenerated), Last = max(TimeGenerated), Users = make_set(csUserName, 10) by csMethod, csUriStem, scStatus
| order by First asc
```

5. Look for new `.aspx`, `.jsp` or `.php` files in application folders after the burst. The FBI lists web shells as a persistence pattern.
6. Compare the source with the test calendar of the security team.

## Act

**Expected benign.**
- Authorized penetration tests, including tests that use ARTEX or a fork of it.
- Vulnerability scanners, uptime monitors, search engine crawlers and API integrations written with python-requests.
- A reverse proxy or load balancer that hides the client: `cIP` is then the proxy, and every user looks like one source. Use the forwarded address instead.

**Escalation.**
- A published string from a source that nobody authorized: open a case, preserve the logs, and check steps 4 and 5 the same day.
- Escalate at once if the source also got an authenticated session, reached an admin interface, or was followed by a new script file on the server.
- Continue with H2 for every account that the source used.
- Do not close the case only because the address was blocked: the agent can return from another one.

## Knowledge

The user agent is the cheapest indicator to change, so a clean result for the strings is weak evidence. The rate, the spread of paths and the error share are harder to hide without slowing the agent down. Logs that hold the full User-Agent and the real client address are the precondition for both searches; fix that gap first if this hunt could not run.
