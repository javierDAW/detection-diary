---
date: 2026-12-23
title: "Demon Cookies: a Microsoft 365 AiTM kit that makes its verification code in the browser and keeps its link alive in calendar invites"
clusters: ["Demon Cookies kit (operators unattributed)"]
cluster_country: "Unattributed"
techniques_enterprise: [T1566.001, T1566.002, T1557, T1539, T1550.004, T1114.003, T1098.002, T1036]
techniques_ics: []
platforms: [cloud-multi]
sectors: [cross-sector, microsoft-365-tenants]
category: identity-cloud
---

# Demon Cookies: a Microsoft 365 AiTM kit that makes its verification code in the browser and keeps its link alive in calendar invites

## TL;DR

ZeroBEC reported on 2026-12-22 a previously undocumented adversary-in-the-middle (AiTM) phishing kit for Microsoft 365, which it calls Demon Cookies, after a trail that began on 2026-12-11. The lure is an "e-Sign Delivered" email with a funding-agreement PDF and a calendar invite whose reminder resurfaces the link two days later; the page shows a nine-character "verification code" that the browser generates and checks itself, so no device authorization request ever appears in Entra, and then redirects to a Microsoft 365 lookalike that relays the real sign-in. The number of victim organizations is not disclosed. For defenders the lesson is twofold: removing the email does not remove the calendar event, and an analyst who searches Entra only for device-code grants would miss the whole challenge.

## Attribution and confidence

- **Cluster:** none. ZeroBEC describes a new kit and names no operator; this repo does not attribute it.
- **Vendor / dates:** ZeroBEC blog (2026-12-22), CSO Online (2026-12-23), The Hacker News and The CyberSec Guru coverage.
- **Confidence:** high for the lure, page behavior and infrastructure as reported by ZeroBEC; medium for kit lineage (code overlap with DEBULL is reported, but shared code is not proof of a shared operator); low for scale, since the victim count is undisclosed and only one French IP appeared in sign-in records examined.

| Overlap | Observation | Weight |
|---|---|---|
| DEBULL (device-code kit) | 7 matching function names and 11 matching variable identifiers; some function pairs above 95% similarity after normalization | Code reuse or common author; Demon Cookies makes the code locally while DEBULL relies on Microsoft's |
| DocuSign variant | Also calls `office_poll.php` but redirects to JIVS | The filename alone does not identify the kit |
| Six other panels | Found across Europe and Asia; no victim sign-ins seen from them | Infrastructure breadth only |

**Genealogy in this repo:** [2026-12-16 Hostile Harbor AiTM scripted M365 takeover](../2026-12-16_Hostile-Harbor-AiTM-Scripted-M365-Takeover-NO_DEVICE-TOTP-Huntress/README.md) and [2026-12-09 Huntress device-code phishing](../2026-12-09_Huntress-Device-Code-Phishing-MH-Rogue-Entra-Devices-ROADtools-PRT-305-Orgs/README.md).

## Kill chain — summary table

| Stage | MITRE | Detail |
|---|---|---|
| 1. Lure | T1566.001, T1566.002 | "e-Sign Delivered" email, funding agreement PDF, calendar invite; all link to the same path |
| 2. Persistence of the link | T1566.002 | Invite reminder (VALARM -PT15M) resurfaces the URL after the email is removed |
| 3. Fake e-sign page | T1036 | Accepts any email, shows "Email Confirmed" and a nine-character code |
| 4. Client-side code | T1036 | Code created and verified in the browser; no device grant in Entra |
| 5. Lookalike sign-in | T1557 | Redirect to a Microsoft 365 lookalike on a different subdomain |
| 6. Session theft | T1539, T1550.004 | MFA completed on the real tenant through the proxy; second sign-in from the panel IP |
| 7. Mailbox follow-on | T1114.003, T1098.002 | Message access, inbox rules, forwarding, replies; not reported for this kit, checked as standard AiTM practice |

![Demon Cookies kill chain](./kill_chain.svg)

The left lane is the victim's mailbox, calendar, browser and tenant; the right lane is the kit's panel, related panels, certificate names, the DEBULL overlap and attribution status. Detection anchors are the full document URL in mail and calendar, sign-ins from the published IPs and the `SignInActivityId` join to Graph activity.

## Stage-by-stage detail

### 1. Lure and calendar persistence

On 2026-12-11 the email body held only "e-Sign Delivered" with a funding-agreement PDF and a calendar invite for a payment reminder, which Outlook rendered as a meeting request. The PDF link and the "Join the meeting" link both go to `noacss[.]pk/dev/assets/hgh/esign`. The invite's VALARM trigger is `-PT15M`, so a reminder resurfaces the link on 2026-12-13. The URL occurs eight times across three MIME parts (three in `text/calendar`, three in `application/ics`, two PDF link annotations), and in the CONFERENCE field the host and path are split across iCalendar lines 23 and 24, so unfolding the lines recovers the URL. Microsoft Defender for Office 365 removes calendar entries on Hard Delete, but not events a user added manually from a calendar file. MITRE: T1566.001, T1566.002.

### 2. Client-side verification code

`/esign/secureshare.html` accepts any email address and shows "Email Confirmed" with a nine-character code. `secureshare.js` sets `API_BASE` to `office_poll.php` on the document host and a fallback `FINAL_REDIRECT_URL` of `av[.]f1maimigp[.]com`. When the POST to `office_poll.php` fails, `generateCode()` calls `generateCodeClientSide()`; the record is saved by `saveClientSession` to sessionStorage and localStorage (pointer `secureshare_active_sid`, key prefix `secureshare_client_`, 30-minute session, 900 s expiry). `verify.html` runs `verifyClientSide()`, then notifies the opener with `postMessage`. Because Microsoft never issues the code, no device authorization request exists in Entra. MITRE: T1036.

```text
secureshare.js line 8   API_BASE = office_poll.php (document host)
secureshare.js line 13  FINAL_REDIRECT_URL = av[.]f1maimigp[.]com   (fallback only)
sign-in lookalike       98oiukjq[.]f1maimigp[.]com                  (different subdomain)
```

### 3. AiTM sign-in and Entra artifacts

The visitor reaches a counterfeit Microsoft 365 sign-in on `98oiukjq[.]f1maimigp[.]com`. ZeroBEC saw two sign-ins for the same account close together, the second from `94.154.32.198`, which also hosts the operator panel. The post does not detail how the proxy handles credentials or tokens and lists no user agents. To link Graph requests to a sign-in, join `MicrosoftGraphActivityLogs.SignInActivityId` to `UniqueTokenIdentifier` across interactive and non-interactive sign-ins. MITRE: T1557, T1539, T1550.004.

### 4. Operator panel and related infrastructure

The panel is labeled "DEMON v3.5.9 - Cookies Panel" (Flask and Werkzeug, port 8443, six-digit operator prompt) with a design brief in its code that suggests AI-assisted development. Six other panels exist across Europe and Asia. Related IPs: `94.154.32.108`, `31.57.219.136`, `217.217.97.251`, `37.120.247.238`, `31.57.38.101`, `104.239.66.6`. Related certificate names: `viewmylogs[.]vip`, `viewmylogs[.]top` and three others listed in the IOC file.

## Detection strategy

### Telemetry that matters

- Email and calendar: `EmailEvents`, `EmailUrlInfo`, `EmailAttachmentInfo`, calendar events in `CloudAppEvents`; search `.ics` parts for the URL.
- Entra: `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `MicrosoftGraphActivityLogs`; Exchange audit in `OfficeActivity`.
- DNS, proxy and firewall logs for the domains and IPs.

### Detection coverage

| Engine | File | Logic |
|---|---|---|
| Sigma | [01_demon_cookies_dns_query_published_domains.yml](./sigma/01_demon_cookies_dns_query_published_domains.yml) | Demon Cookies AiTM Kit - DNS Query for Published Phishing or Panel Domains |
| Sigma | [02_demon_cookies_proxy_secureshare_office_poll_url.yml](./sigma/02_demon_cookies_proxy_secureshare_office_poll_url.yml) | Demon Cookies AiTM Kit - Fake e-Sign Page and office_poll.php Requests |
| Sigma | [03_demon_cookies_entra_signin_from_published_ips.yml](./sigma/03_demon_cookies_entra_signin_from_published_ips.yml) | Demon Cookies AiTM Kit - Entra ID Sign-in From Published Operator IP Addresses |
| Sigma | [04_m365_mailbox_rule_or_forwarding_change_after_aitm.yml](./sigma/04_m365_mailbox_rule_or_forwarding_change_after_aitm.yml) | M365 Mailbox Rule or Forwarding Change to Review After AiTM Sign-in |
| KQL | [k1_demon_cookies_email_url_and_calendar_attachment.kql](./kql/k1_demon_cookies_email_url_and_calendar_attachment.kql) | Demon Cookies - lure email, document URL and calendar or PDF attachment |
| KQL | [k2_demon_cookies_signins_and_graph_activity_join.kql](./kql/k2_demon_cookies_signins_and_graph_activity_join.kql) | Demon Cookies - Entra sign-ins from published IPs joined to Microsoft Graph activity |
| KQL | [k3_demon_cookies_post_signin_mailbox_and_calendar_activity.kql](./kql/k3_demon_cookies_post_signin_mailbox_and_calendar_activity.kql) | Demon Cookies - mailbox rules, forwarding, sent mail and calendar traces after a suspect sign-in |
| YARA | [demon_cookies_aitm_kit_2026.yar](./yara/demon_cookies_aitm_kit_2026.yar) | Behavior and string rules from published artifact names; low confidence where no sample was reviewed |
| Suricata | [demon_cookies_aitm_network_iocs_2026.rules](./suricata/demon_cookies_aitm_network_iocs_2026.rules) | Network rules for published infrastructure and policy; sids in the 3183000001-3184000005 range |

Rules are based on the published URL path, domains, IPs and code strings; no kit sample was available, so YARA is validated only on synthetic positives and negatives. `office_poll.php` alone is weak because a DocuSign variant uses it. Sigma 04 is behavior-only, with starting windows chosen by the rule author, not by ZeroBEC. Suricata rules loaded in a Suricata 7.0.3 test; KQL and hunt commands were not executed.

### Threat hunting hypotheses

- **H1:** A calendar event or `.ics` attachment still holds the lure URL after the email was removed. See [peak_h1_calendar_borne_link_survives_email_purge.md](./hunts/peak_h1_calendar_borne_link_survives_email_purge.md).
- **H2:** Client-side code pages and sign-ins from panel IPs exist, with no matching device-code grant. See [peak_h2_client_side_code_and_panel_signins_with_graph_join.md](./hunts/peak_h2_client_side_code_and_panel_signins_with_graph_join.md).
- **H3:** Mailbox rules, forwarding and new authentication methods followed a suspect sign-in. See [peak_h3_mailbox_changes_and_session_revocation_scope.md](./hunts/peak_h3_mailbox_changes_and_session_revocation_scope.md).

## Incident response playbook

### First 60 minutes (triage)

1. Search mail, attachments and calendars for the full URL `noacss.pk/dev/assets/hgh/esign` and the three file hashes.
2. Remove matching emails and the calendar events; check manually added events too.
3. Search sign-ins and Graph activity for the published IPs; join Graph to the sign-in with `SignInActivityId` and `UniqueTokenIdentifier`.
4. For any confirmed victim: revoke sessions and tokens, reset credentials, review authentication methods and registered devices.
5. Review inbox rules, forwarding, sent items and message access for the sign-in window.
6. Block the domains and IPs; notify users who clicked.

### Artifacts to collect

| Artifact | Path | Tool | Why |
|---|---|---|---|
| Lure email and attachments | mailbox / quarantine | Defender, `Get-MessageTrace` | URL and hashes |
| Calendar events | user calendars | Graph, Exchange | Reminder persistence |
| Sign-in records | Entra logs | KQL | Panel IP and token ids |
| Graph activity | `MicrosoftGraphActivityLogs` | KQL | What the token read |
| Mailbox audit | `OfficeActivity` | KQL | Rules, forwarding, sends |
| DNS and proxy logs | SIEM | KQL | Contact with kit domains |

### IR queries and commands

```kql
// Author: Jarmi
let panel_ips = dynamic(["94.154.32.198","94.154.32.108","31.57.219.136","217.217.97.251","37.120.247.238","31.57.38.101","104.239.66.6"]);
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(30d)
| where IPAddress in (panel_ips)
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, ResultType, UniqueTokenIdentifier
```

```powershell
# Author: Jarmi
Get-InboxRule -Mailbox user@contoso.com | Select-Object Name,Enabled,ForwardTo,RedirectTo,DeleteMessage
Get-Mailbox user@contoso.com | Select-Object ForwardingAddress,ForwardingSmtpAddress,DeliverToMailboxAndForward
```

### Containment, eradication, recovery

- **Exit criteria:** sessions and refresh tokens revoked, rules and forwarding removed, malicious calendar events gone, credentials and authentication methods reviewed.
- **Do not:** treat email removal as complete, or conclude "no phishing" because no device-code grant exists in Entra.

### Recovery validation

Re-run the sign-in and mailbox queries for several weeks and confirm that new sign-ins from unmanaged devices are blocked by Conditional Access.

## IOCs

No CVE applies (phishing kit). Highest-value items below; the full list is in the CSV.

| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| url | noacss.pk/dev/assets/hgh/esign | Lure URL, page `/esign/secureshare.html` | high | ZeroBEC |
| domain | f1maimigp.com | Fallback redirect and sign-in lookalike parent | high | ZeroBEC |
| domain | 98oiukjq.f1maimigp.com | Microsoft 365 lookalike sign-in | high | ZeroBEC |
| ipv4 | 94.154.32.198 | Operator panel, port 8443, second sign-in source | high | ZeroBEC |
| ipv4 | 94.154.32.108 | Related IP, no victim sign-ins reported | medium | ZeroBEC |
| sha256 | 5d458ce6c1bb54d4fea00641225726a680273d578e561d6cf1f5d14a04bfb0ca | Lure email | high | ZeroBEC |
| sha256 | 20b0b0c3e13f6807414372286e662b5fc0f72a222d182f0c514f54f30c457f53 | Lure PDF | high | ZeroBEC |
| sha256 | 4795cd1745272f428b342210562532a9a6e46b61fbeea5cfb4d7731677f43171 | Lure calendar invite | high | ZeroBEC |
| string | secureshare_active_sid | Client-side session pointer | high | ZeroBEC |
| string | generateCodeClientSide | Local code generator | high | ZeroBEC |
| string | DEMON v3.5.9 - Cookies Panel | Panel title | high | ZeroBEC |

Full list in [iocs.csv](./iocs.csv). Domains and IPs age quickly; the URL path and the code strings are the more durable anchors.

## Secondary findings

- **Storm-3429 and Ivanti cloud ITSM (Cloud Security Alliance briefing, 2026-12-23):** the briefing says Entra secrets stolen from Ivanti cloud ITSM became tenant persistence that survives rotation; summary only, source article not reviewed.
- **Com clusters and OAuth token theft (Unit 42 via Brandefense):** AiTM proxies, help-desk vishing and browser extensions used to steal tokens before bulk cloud file theft; summary only.
- **pymilvus 3.0.6 (StepSecurity, 2026-12-22):** credential stealer published through the project's own pipeline; covered on 2026-12-24.

## Pedagogical anchors

- Absence of a device-code grant in Entra does not mean absence of phishing: the code may never have touched Microsoft.
- Email remediation is incomplete while the calendar event still holds the link.
- Hunt the full URL, not the host: the sign-in lookalike sits on a different subdomain from the configured fallback.
- Shared code between kits (DEBULL and Demon Cookies) suggests lineage but not common operators; weigh it as such.

## What's in this folder

| File | Purpose | Link |
|---|---|---|
| README.md | This analysis. | [README.md](./README.md) |
| kill_chain.svg | Two-lane kill chain diagram. | [kill_chain.svg](./kill_chain.svg) |
| iocs.csv | Full indicator list. | [iocs.csv](./iocs.csv) |
| sigma/01_demon_cookies_dns_query_published_domains.yml | Detection rule. | [01_demon_cookies_dns_query_published_domains.yml](./sigma/01_demon_cookies_dns_query_published_domains.yml) |
| sigma/02_demon_cookies_proxy_secureshare_office_poll_url.yml | Detection rule. | [02_demon_cookies_proxy_secureshare_office_poll_url.yml](./sigma/02_demon_cookies_proxy_secureshare_office_poll_url.yml) |
| sigma/03_demon_cookies_entra_signin_from_published_ips.yml | Detection rule. | [03_demon_cookies_entra_signin_from_published_ips.yml](./sigma/03_demon_cookies_entra_signin_from_published_ips.yml) |
| sigma/04_m365_mailbox_rule_or_forwarding_change_after_aitm.yml | Detection rule. | [04_m365_mailbox_rule_or_forwarding_change_after_aitm.yml](./sigma/04_m365_mailbox_rule_or_forwarding_change_after_aitm.yml) |
| kql/k1_demon_cookies_email_url_and_calendar_attachment.kql | Detection query. | [k1_demon_cookies_email_url_and_calendar_attachment.kql](./kql/k1_demon_cookies_email_url_and_calendar_attachment.kql) |
| kql/k2_demon_cookies_signins_and_graph_activity_join.kql | Detection query. | [k2_demon_cookies_signins_and_graph_activity_join.kql](./kql/k2_demon_cookies_signins_and_graph_activity_join.kql) |
| kql/k3_demon_cookies_post_signin_mailbox_and_calendar_activity.kql | Detection query. | [k3_demon_cookies_post_signin_mailbox_and_calendar_activity.kql](./kql/k3_demon_cookies_post_signin_mailbox_and_calendar_activity.kql) |
| yara/demon_cookies_aitm_kit_2026.yar | Detection rule. | [demon_cookies_aitm_kit_2026.yar](./yara/demon_cookies_aitm_kit_2026.yar) |
| suricata/demon_cookies_aitm_network_iocs_2026.rules | Detection rule. | [demon_cookies_aitm_network_iocs_2026.rules](./suricata/demon_cookies_aitm_network_iocs_2026.rules) |
| hunts/peak_h1_calendar_borne_link_survives_email_purge.md | PEAK hunt. | [peak_h1_calendar_borne_link_survives_email_purge.md](./hunts/peak_h1_calendar_borne_link_survives_email_purge.md) |
| hunts/peak_h2_client_side_code_and_panel_signins_with_graph_join.md | PEAK hunt. | [peak_h2_client_side_code_and_panel_signins_with_graph_join.md](./hunts/peak_h2_client_side_code_and_panel_signins_with_graph_join.md) |
| hunts/peak_h3_mailbox_changes_and_session_revocation_scope.md | PEAK hunt. | [peak_h3_mailbox_changes_and_session_revocation_scope.md](./hunts/peak_h3_mailbox_changes_and_session_revocation_scope.md) |

## Sources

- [ZeroBEC: Inside Demon Cookies, a New Microsoft 365 AiTM Phishing Kit](https://zerobec.com/blog/demon-cookies-microsoft-365-aitm-phishing-kit)
- [CSO Online: Demon Cookies AiTM campaign exploits calendar invites](https://www.csoonline.com/article/4264772/demon-cookies-aitm-campaign-exploits-calendar-invites-to-keep-microsoft-365-phishing-links-alive.html)
- [The CyberSec Guru: Demon Cookies phishing kit](https://thecybersecguru.com/news/demon-cookies-phishing-kit-microsoft-365)
- [The Hacker News: new Demon Cookies phishing kit](https://thehackernews.com/2026/12/new-demon-cookies-phishing-kit-enables.html)
- [Cloud Security Alliance: CISO Daily Briefing 2026-12-23](https://labs.cloudsecurityalliance.org/research/ciso-daily-briefing-20261223)
- [Brandefense: How six Com clusters hijack OAuth tokens](https://brandefense.io/security-news/the-com-identity-extortion-oauth-cloud-lateral-movement/)
