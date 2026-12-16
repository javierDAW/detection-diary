---
date: 2026-12-16
title: "Hostile Harbor: AiTM kit scripts Microsoft 365 takeover and registers its own NO_DEVICE authenticator within seconds"
clusters: ["Unattributed (Hostile Harbor AiTM kit, RedLogin variant)"]
cluster_country: "Unattributed"
techniques_enterprise: [T1566.002, T1204.001, T1608.005, T1557, T1528, T1550.001, T1078.004, T1098.005, T1564.008, T1114.002, T1213.002, T1534, T1090.002, T1497.001]
techniques_ics: []
platforms: [cloud-multi]
sectors: [cross-sector]
category: identity-cloud
---

# Hostile Harbor: AiTM kit scripts Microsoft 365 takeover and registers its own NO_DEVICE authenticator within seconds

## TL;DR

Huntress reported on 2026-12-14 an adversary-in-the-middle (AiTM) phishing kit it calls Hostile Harbor, tied to more than 2,890 successful logins across 286 identities in 265 partner organizations. Lures arrive from compromised business contacts; some links bounce through Microsoft's own sign-in service with `prompt=none`, the password is relayed through residential proxies near the victim, and the kit takes the session after the victim approves a real MFA prompt. It then registers a software authenticator named `NO_DEVICE`, as little as 18 seconds after the first sign-in, so a password reset does not evict the attacker. Huntress first captured the kit in September 2026 and has seen its main server in detections since February. It matters today because the response checklist has to include the MFA method inventory, not only the password and the sessions.

## Attribution and confidence

- **Cluster:** unattributed. Huntress names the kit, not an actor, and assesses with moderate-to-high confidence that it is a variant of the RedLogin kit reported by Push Security.
- **Vendor / date:** Huntress, 2026-12-14; summarised by BleepingComputer (2026-12-15) and Cyber Security News.
- **Confidence:** high for the behaviour and the published indicators; none for actor attribution.

| Overlap | Observation | Weight |
|---|---|---|
| RedLogin (Push Security) | Huntress assesses Hostile Harbor as a variant; BleepingComputer reports infrastructure overlap | Moderate-to-high (vendor) |
| Device-code campaigns | Same goal (durable Entra access), different entry: here passwords and MFA are relayed, not device codes | Contrast only |
| Residential proxy vendor | Password stage exits through Proxy-Seller | Shared service, not attribution |

**Genealogy in this repo:** [2026-12-09 device-code phishing with rogue Entra devices](../2026-12-09_Huntress-Device-Code-Phishing-MH-Rogue-Entra-Devices-ROADtools-PRT-305-Orgs/README.md), [2026-07-22 ARToken / EvilTokens](../../07/2026-07-22_ARToken-EvilTokens-BEC-DeviceCode-InboxRule-PhaaS/README.md) and [2026-10-28 token spray and replay](../../10/2026-10-28_Huntress-M365-Token-Spray-and-Replay-1337-Services-Rogue-Entra-Devices-MFA-Wipe-BEC-Inbox-Rules/README.md). The durable object here is an authenticator method, not a device record.

## Kill chain — summary table

| Stage | MITRE | Detail |
|---|---|---|
| 1. Lure | T1566.002, T1204.001 | Mail from a compromised contact (invoice, e-signature, shared document, HR handbook); first hop on SendGrid, Google, Smartsheet or OneDrive |
| 2. Sign-in bounce | T1608.005 | `oauth2/v2.0/authorize` with `prompt=none` to a disposable lure app; Microsoft's failure redirect lands on the attacker page, victim email in `state` |
| 3. Gate | T1497.001 | PHP page behind Cloudflare Turnstile; datacenter visitors and devtools users are sent to decoys |
| 4. Password and MFA relay | T1557, T1090.002 | Password via residential proxy near the victim; the kit polls MFA and receives the session token |
| 5. Scripted persistence | T1098.005, T1528 | Software TOTP method `NO_DEVICE` registered through My Sign-Ins / Account Controls V2 |
| 6. Replay | T1550.001, T1078.004 | Session reused from separate hosting (median 3.5 minutes) |
| 7. Objective | T1564.008, T1114.002, T1213.002, T1534 | Inbox rules named `.`, `..`, `...`; mail, SharePoint and M365 admin access; onward phishing (assessed) |

![Hostile Harbor kill chain](./kill_chain.svg)

The left lane is what the victim tenant can see (mail, sign-in logs, audit logs, mailbox); the right lane is attacker infrastructure. The strongest anchors are the unseen-app sign-in failure, the `NO_DEVICE` registration and the punctuation-only inbox rule.

## Stage-by-stage detail

### 1. Lure

Messages come from already-compromised business contacts. Links often start on a trusted service before redirecting, which defeats reputation filtering of the first URL. MITRE: T1566.002, T1204.001.

### 2. Sign-in bounce through Microsoft

Some lures link to the real Microsoft endpoint. The disposable app is registered in an attacker tenant, so silent authorisation fails and Microsoft redirects the browser to the attacker's reply URL.

```text
https://login.microsoftonline.com/<tenant>/oauth2/v2.0/authorize?client_id=<lure app>&prompt=none&state=<victim email>
AADSTS7000229  (user has an active Microsoft session)
AADSTS50058    (no session found)
```

In the victim tenant the click is a failed sign-in (`UserLoginFailed`, 7000229) for an application ID never seen before, from the user's usual IP and browser, 1 to 7 minutes before the takeover sign-ins. Only 8-character prefixes of the eleven lure apps are published (`9579c895`, `5d441f36`, `28e2122d`, `3b85114c`, `71489ddd`, `4b121d9e`, `801b82e7`, `db2d8342`, `0c017aa1`, `3957808d`, `b427f22f`). MITRE: T1608.005.

### 3. Anti-analysis gate

The landing page sits behind Cloudflare Turnstile (sitekey `0x4AAAAAAGc1gJnWBL7SJbiQ`, earlier `0x4AAAAAAGITpg_VPGvwV4G9`), filters datacenter visitors and redirects flagged ones to `href[.]li/?{site}#devtools-detected`. A recent build scatters 45 hidden characters through the "Please wait" text. MITRE: T1497.001.

### 4. Password and MFA relay

The password stage is relayed through residential proxies close to the victim, which weakens location-based Conditional Access and IP blocklists. A Socket.IO backend (`deck-luck[.]com`, earlier `manlivep[.]org`) drives the page. If the victim does not approve in time the tenant logs `50074`, `500121` or `50203`. MITRE: T1557, T1090.002.

### 5. Scripted authenticator registration

```text
Method name : NO_DEVICE
Type        : 2 (SoftwareTokenActivated)
Path        : My Sign-Ins / Account Controls V2
Timing      : as little as 18 s after the first sign-in
```

The method survives a password reset. Huntress observed the full takeover sequence in 206 of 256 incidents examined closely. MITRE: T1098.005, T1528.

### 6. Session replay

The takeover host moved from Namecheap (`159.198.75[.]197`) to Hostinger (`2a02:4780:75:359a::1`) in mid-November. Sessions were replayed from separate hosting, for example `128.254.195[.]93` (seen on seven victims). MITRE: T1550.001, T1078.004.

### 7. Post-compromise

Inbox rules named `.`, `..` or `...` hide mail from specific domains. The operator reads mail and reaches SharePoint and Microsoft 365 admin services. Huntress infers that hijacked mailboxes send the next lures. MITRE: T1564.008, T1114.002, T1213.002, T1534.

## Detection strategy

### Telemetry that matters

- Entra ID `SigninLogs` and `AADNonInteractiveUserSignInLogs`: AppId, ResultType, IP, ASN.
- Entra ID `AuditLogs`: security-info registration events.
- Unified Audit Log / `OfficeActivity`: `New-InboxRule`, `Set-InboxRule`, `UpdateInboxRules`, `MailItemsAccessed`.
- `EmailEvents` and `EmailUrlInfo` for the lure.
- DNS, proxy and TLS SNI logs for the published domains.

### Detection coverage

| Engine | File | Logic |
|---|---|---|
| Sigma | [01](./sigma/01_entra_authenticator_no_device_totp_registration.yml) | Security-info event containing `NO_DEVICE` |
| Sigma | [02](./sigma/02_entra_signin_hostile_harbor_lure_app_bounce.yml) | AppId starting with a published lure-app prefix |
| Sigma | [03](./sigma/03_m365_inbox_rule_punctuation_only_name.yml) | Inbox rule named `.`, `..` or `...` |
| Sigma | [04](./sigma/04_dns_query_hostile_harbor_campaign_domains.yml) | DNS queries to campaign domains |
| KQL | [k1](./kql/k1_signin_then_security_info_registration_no_device.kql) | Sign-in followed by authenticator registration |
| KQL | [k2](./kql/k2_lure_app_bounce_then_datacenter_takeover.kql) | Lure-app failure followed by a sign-in from another IP |
| KQL | [k3](./kql/k3_one_ip_security_info_multi_identity_and_dot_inbox_rules.kql) | One IP across identities, plus punctuation rules |
| YARA | [rules](./yara/hostile_harbor_aitm_landing_and_lure.yar) | Landing page HTML and `prompt=none` lure links |
| Suricata | [rules](./suricata/hostile_harbor_aitm_infrastructure.rules) | DNS, TLS SNI and decrypted HTTP (sids 9176000001-9176000006) |

KQL and Suricata were not executed. The YARA file was compiled and its lure rule matched a synthetic link; it was not tested on kit samples.

### Threat hunting hypotheses

- **H1:** an AiTM sign-in is followed within minutes by a new software authenticator. See [H1](./hunts/peak_h1_no_device_totp_registration_after_signin.md).
- **H2:** a `prompt=none` bounce for an unseen app precedes a residential then datacenter sign-in. See [H2](./hunts/peak_h2_lure_app_prompt_none_bounce_to_takeover.md).
- **H3:** one datacenter IP touches several identities and leaves punctuation-only inbox rules. See [H3](./hunts/peak_h3_shared_datacenter_ip_security_info_and_dot_inbox_rules.md).

## Incident response playbook

### First 60 minutes (triage)

1. Revoke all sessions and refresh tokens for the affected user.
2. List authentication methods and delete `NO_DEVICE` and any method the user cannot explain.
3. Reset the password, then confirm that no new method appeared after the reset.
4. Export and remove suspicious inbox rules.
5. Search every identity that signed in from the same IPs.
6. Purge the lure from all mailboxes and warn the victim's recent correspondents.

### Artifacts to collect

| Artifact | Path | Tool | Why |
|---|---|---|---|
| Sign-in logs (interactive and non-interactive) | Entra ID | Sentinel / Graph | Bounce, relay and replay timeline |
| Directory audit logs | Entra ID | Sentinel / Graph | Method registration and its IP |
| Unified Audit Log with `MailItemsAccessed` | Purview | `Search-UnifiedAuditLog` | Mail read and rules created |
| Inbox rules | Exchange Online | `Get-InboxRule` | Hidden domains reveal the fraud target |
| Original lure message | Mailbox | eDiscovery | Link chain and compromised sender |

### IR queries and commands

```powershell
# Author: Jarmi
Revoke-MgUserSignInSession -UserId <upn>
Get-MgUserAuthenticationMethod -UserId <upn> | Format-List Id, AdditionalProperties
Get-InboxRule -Mailbox <upn> -IncludeHidden | Format-List Name, Enabled, From, MoveToFolder, DeleteMessage
Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) -UserIds <upn> -ResultSize 5000
```

### Containment, eradication, recovery

- **Exit criteria:** only known authentication methods remain; no punctuation-only rules; no sign-ins from the takeover or replay addresses after revocation; affected partners notified.
- **Do not:** reset the password and close the ticket; block only the residential proxy IPs; delete inbox rules before exporting them.
- Require phishing-resistant MFA (FIDO2, passkeys, Windows Hello for Business), protect security-info registration with Conditional Access, and restrict user consent to multitenant apps.

### Recovery validation

Re-run k1 and k3 daily for two weeks. Confirm with the user that every listed method belongs to them.

## IOCs

Indicators are defanged and age quickly; several hosts were already quiet at publication. No CVE is involved, so there is no `kev.md`.

| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| string | NO_DEVICE | Name of the attacker-registered authenticator | high | Huntress |
| ipv6 | 2a02:4780:75:359a::1 | Takeover host (Hostinger), current at publication | high | Huntress |
| ipv4 | 159.198.75[.]197 | Earlier takeover host, quiet since 2026-11-14 | medium | Huntress |
| ipv4 | 128.254.195[.]93 | Follow-on session replay, seven victims | high | Huntress |
| domain | deck-luck[.]com | Active Socket.IO relay backend | high | Huntress |
| domain | manlivep[.]org | Earlier relay backend | medium | Huntress |
| domain | yjmssdxcsi.jacobsncompany[.]com | Landing page | high | Huntress |
| domain | pvfzfufzek.plandekl[.]pl | Landing page | high | Huntress |
| domain | thdferjgfq.zimageeditor[.]com | Landing page | high | Huntress |
| domain | 1cb1532c.doc-expired.pages[.]dev | Fake expired-document page | medium | Huntress |
| domain | shelngroup[.]com | Lure page | medium | Huntress |
| string | 0x4AAAAAAGc1gJnWBL7SJbiQ | Current Turnstile sitekey | medium | Huntress |
| ipv4 | 203.161.62[.]196 | Password relay, quiet since 2026-11-23 | low | Huntress |
| string | 9579c895 | Lure app client ID prefix | medium | Huntress |

Full list in [iocs.csv](./iocs.csv).

## Secondary findings

- **zotero-mcp-server 0.18.1 (PyPI):** GBHackers reports that a hijacked maintainer release pipeline shipped a downloader that runs when an MCP client starts the package. Socket found both payloads failed in testing; the release is still unsafe. [GBHackers](https://gbhackers.com/zotero-mcp-server/)
- **DEUTZ SerDia updates:** BleepingComputer (2026-12-15) reports that the update infrastructure of the engine diagnostic software delivered an information stealer to hundreds of organizations. [BleepingComputer](https://www.bleepingcomputer.com/news/security/ai-powered-attack-hijacked-deutz-serdia-updates-to-push-infostealer/)

## Pedagogical anchors

- MFA that can be approved or typed into a proxied page can be relayed; origin-bound credentials cannot.
- After any AiTM case, the authentication method list is part of containment.
- A link to a Microsoft host is not proof of safety: a silent authorisation failure is also a redirect.
- Aggregate rare actions by source IP across users; one mailbox rarely shows a campaign.

## What's in this folder

| File | Purpose | Link |
|---|---|---|
| README.md | This analysis | [README.md](./README.md) |
| kill_chain.svg | Two-lane kill chain | [kill_chain.svg](./kill_chain.svg) |
| iocs.csv | Full indicator list | [iocs.csv](./iocs.csv) |
| sigma/ | Four Sigma rules | [01](./sigma/01_entra_authenticator_no_device_totp_registration.yml), [02](./sigma/02_entra_signin_hostile_harbor_lure_app_bounce.yml), [03](./sigma/03_m365_inbox_rule_punctuation_only_name.yml), [04](./sigma/04_dns_query_hostile_harbor_campaign_domains.yml) |
| kql/ | Three Sentinel queries | [k1](./kql/k1_signin_then_security_info_registration_no_device.kql), [k2](./kql/k2_lure_app_bounce_then_datacenter_takeover.kql), [k3](./kql/k3_one_ip_security_info_multi_identity_and_dot_inbox_rules.kql) |
| yara/ | Landing and lure rules | [yar](./yara/hostile_harbor_aitm_landing_and_lure.yar) |
| suricata/ | Network rules | [rules](./suricata/hostile_harbor_aitm_infrastructure.rules) |
| hunts/ | Three PEAK hunts | [H1](./hunts/peak_h1_no_device_totp_registration_after_signin.md), [H2](./hunts/peak_h2_lure_app_prompt_none_bounce_to_takeover.md), [H3](./hunts/peak_h3_shared_datacenter_ip_security_info_and_dot_inbox_rules.md) |

## Sources

- [Huntress: Hostile Harbor Phishing Kit Launches a Scripted Account Takeover in Seconds](https://www.huntress.com/blog/hostile-harbor-phishing-kit)
- [BleepingComputer: Phishing kit hijacks 2,800 Microsoft 365 accounts in automated attacks](https://bleepingcomputer.com/news/security/hostile-harbor-phishing-kit-hijacks-microsoft-365-accounts-in-seconds)
- [Cyber Security News: Hostile Harbor Phishing Kit](https://cybersecuritynews.com/hostile-harbor-phishing-kit/)
- [Hendry Adrian: Hostile Harbor indicator summary](https://cyber.hendryadrian.com/article/21691/hostile-harbor-phishing-kit-automates-microsoft-account-takeovers-within-seconds)
