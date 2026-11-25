---
date: 2026-11-25
title: "O-UNC-053 and the INCEPTION leak site: legal-themed SSO vishing against Okta and NetIQ sign-in pages"
clusters: ["O-UNC-053 (Okta); possible ShinyHunters rebrand to INCEPTION"]
cluster_country: "Unknown (English-speaking vishing crew; North America victims)"
techniques_enterprise: [T1583.001, T1598.004, T1566.004, T1111, T1621, T1078.004, T1213, T1657]
techniques_ics: []
platforms: [cloud-multi]
sectors: [technology, healthcare, finance, retail, automotive, entertainment, gaming]
category: identity-cloud
---

# O-UNC-053 and the INCEPTION leak site: legal-themed SSO vishing against Okta and NetIQ sign-in pages

## TL;DR

Okta Threat Intelligence reported on 2026-11-24 that cluster O-UNC-053, tracked since March 2026 and previously assessed as ShinyHunters-affiliated, very likely rebranded to a new data leak site called INCEPTION, first seen on 2026-11-16. The crew phones employees, steers them to lookalike SSO sign-in pages on legal-themed domains such as legal-<target>.com, and coaches them into giving credentials, one-time passcodes and push approvals. Stolen SaaS data is then used for extortion. The kit does not defeat passkeys or Okta FastPass. Today matters because the legal theme has run since late October (Unit 42, relayed: 70+ domains) and seven victims are already claimed on the site, while almost no technical indicators are public: no IPs, hashes or phone numbers.

## Attribution and confidence

- **Cluster:** O-UNC-053 (Okta Threat Intelligence, Moussa Diallo and Katie Nickels). Leak-site brand: INCEPTION.
- **Vendors and dates:** Okta via The Hacker News and Help Net Security (both 2026-11-24); ReversingLabs infrastructure analysis (Robert Simmons) via Help Net Security; Threadlinqs TL-2026-6730 (AI-drafted secondary, 2026-11-23). The Okta primary post was not read by this analysis.
- **Confidence:** `low` for the actor link to INCEPTION (Okta says rebrand is "very likely" but does not say O-UNC-053 runs the site); `medium` for the vishing mechanics (several outlets agree).

| Source | Claim | Overlap |
|---|---|---|
| Okta (via The Hacker News) | O-UNC-053 may have rebranded to INCEPTION; ShinyHunters site offline since late September after arrests | Same infrastructure and TTPs before and after the gap |
| ReversingLabs (via Help Net Security) | Lure domains have no MX, DKIM or DMARC records; kit copies the target IdP page | Confirms voice, not email, as delivery |
| Threadlinqs TL-2026-6730 | 28 sample lure domains, onion address, 21 confirmed, 41 high-confidence, 4 medium lure domains | Secondary, AI-drafted; domain list not independently confirmed |

**Genealogy in this repo:** [2026-07-15 O-UNC-066 Pink Entra passkey-enrollment vishing](../../07/2026-07-15_O-UNC-066-Pink-Entra-Passkey-Enrollment-Vishing/README.md) (same Okta vishing family, different cluster) and [2026-05-27 BlackFile UNC6671](../../05/2026-05-27_BlackFile-UNC6671-CordialSpider-SaaS-Extortion/README.md) (SaaS extortion by voice). Okta names both as similar clusters.

## Kill chain — summary table

| Stage | MITRE | Detail |
|---|---|---|
| 1. Lure domain registration | T1583.001, T1598.004 | Legal-pattern domains at NiceNIC, Spaceship, Tucows, NameSilo; Cloudflare within minutes |
| 2. Lookalike SSO page | T1583.001 | Okta widget or NetIQ / OpenText Access Manager clone with a visitor filter |
| 3. Vishing call | T1566.004 | Operators phone employees and direct them to the page |
| 4. Credential, OTP and push relay | T1111, T1621, T1078.004 | Victim gives password, passcode and approves push |
| 5. Persistence and SaaS data theft | T1078.004, T1213 | Takeover of SSO-reachable SaaS; persistence step is a hunting clue, not reported |
| 6. Extortion | T1657 | Victim data listed on the INCEPTION leak site |

![O-UNC-053 INCEPTION kill chain](./kill_chain.svg)

The diagram is a single lane because the whole chain happens on the victim side of identity: red stages (3, 4, 6) are where a person or a leak-site claim is involved. Detection anchors are the legal-pattern domain lookups (stage 1-2), the new MFA factor after a push-approved sign-in (stage 4-5) and the bulk SaaS export (stage 5).

## Stage-by-stage detail

### 1. Lure domain registration (T1583.001, T1598.004)

Okta lists four naming patterns, and ReversingLabs adds registrar, timing and DNS habits via secondary reporting:

```text
legal-<target>.com    legaldept-<target>.com    <target>.legal    <target>-legal.com
```

Registrars: NiceNIC, Spaceship, Tucows, NameSilo. Registrations cluster in the evening UTC window and move behind Cloudflare within minutes (Threadlinqs, secondary). Lures were registered 3-20 days before the victim appeared on the leak site. The lure domains carry no MX, DKIM or DMARC records.

### 2. Lookalike SSO page and visitor filter (T1583.001)

The kit copies the target identity provider: most targets reach a page that mimics an Okta tenant, while the Lucid Motors lure copies a NetIQ / OpenText Access Manager login (ReversingLabs, via Help Net Security). Unwanted visitors are forwarded to the real authentication infrastructure or a benign corporate site. How visitors are classified is not published.

### 3. Vishing call (T1566.004)

Operators phone staff and walk them through the page. Themes: help desk, support, claims, and since late October legal. Call scripts and numbers are not published.

### 4. Credential, OTP and push relay (T1111, T1621, T1078.004)

The victim enters credentials and one-time passcodes and approves a push. Okta says the kit does not bypass phishing-resistant methods such as passkeys and Okta FastPass. No attacker IP, ASN or user agent is published, so detection has to use a per-user baseline.

### 5. Persistence and SaaS data theft (T1078.004, T1213)

Okta reports SaaS access after takeover and data theft. A new MFA factor or device after the sign-in is the expected persistence step but is a generic hunting clue here, not a reported fact. Which applications were drained is not published.

### 6. Extortion (T1657)

The INCEPTION site listed O-UNC-053 victim data as of 2026-11-16. ReversingLabs counts claims for AMD, Cigna Healthcare, Henry Schein, Paychex, PepsiCo, AutoZone and Lucid Motors. All claims are unverified; the lookalike domain existing does not mean a breach.

## Detection strategy

### Telemetry that matters

- DNS and web proxy logs (lure domain resolution and browsing); Defender XDR `DeviceNetworkEvents`, `DeviceEvents`.
- Okta System Log: `user.session.start`, `user.authentication.auth_via_mfa`, `user.mfa.factor.activate`, `user.mfa.factor.reset_all`.
- Entra `SigninLogs`, `AuditLogs`; Defender `CloudAppEvents` for downloads and exports.
- Helpdesk and telephony records for reports of unsolicited calls.

### Detection coverage

| Engine | File | Logic |
|---|---|---|
| Sigma | [01](./sigma/01_newly_registered_legal_lookalike_domain_dns_query.yml) | DNS query for sample lure domains and own-brand legal patterns |
| Sigma | [02](./sigma/02_proxy_access_to_legal_pattern_lookalike_domain.yml) | Proxy access to the same domains |
| Sigma | [03](./sigma/03_okta_new_device_or_factor_enrolment_after_push_approval.yml) | Okta factor activation or reset (correlation in SIEM) |
| Sigma | [04](./sigma/04_okta_or_entra_bulk_download_or_export_after_new_session.yml) | Bulk download or export operations |
| KQL | [k1](./kql/k1_legal_pattern_lookalike_domain_resolution_and_browsing.kql) | Legal-pattern regex over network and DNS events |
| KQL | [k2](./kql/k2_push_approved_signin_new_network_then_new_mfa_method.kql) | MFA sign-in from a new network, then a new MFA method within 30 minutes |
| KQL | [k3](./kql/k3_saas_bulk_download_within_2h_of_new_device_signin.kql) | New device sign-in, then 200+ downloads in an hour |
| YARA | [yara](./yara/inception_o_unc_053_legal_lookalike_page_generic.yar) | Captured Okta or NetIQ pages with legal-pattern hostnames |
| Suricata | [rules](./suricata/o_unc_053_legal_lookalike_dns_tls_leads.rules) | sids 9155001-9155004, DNS and SNI leads |

All rules are generic and low confidence: no IP, hash, user agent or URL path was published. Pattern rules are noisy and need your own brand strings.

### Threat hunting hypotheses

- **H1:** employees resolve legal-pattern domains registered in the last 20 days. [peak_h1](./hunts/peak_h1_legal_lookalike_domain_resolution_and_registration_age.md)
- **H2:** a push-approved sign-in from a new network is followed by a new MFA factor or device. [peak_h2](./hunts/peak_h2_vishing_followed_by_new_mfa_factor_or_device.md)
- **H3:** a session that is new for the user bulk-exports SaaS data. [peak_h3](./hunts/peak_h3_saas_bulk_export_after_takeover.md)

## Incident response playbook

### First 60 minutes (triage)

1. Confirm the report: who called, what number, what page, what was typed, what was approved.
2. Pull the Okta and Entra sign-ins for the user over 24 hours; mark MFA-satisfied events from new networks.
3. Revoke sessions and tokens, reset the password, and remove any MFA factor or device added after the call.
4. Block the lure domain at DNS and proxy; search all users for the same domain.
5. Check SaaS audit logs for downloads and exports from the compromised session.
6. Warn the helpdesk and staff about the legal-themed call pretext.

### Artifacts to collect

| Artifact | Path | Tool | Why |
|---|---|---|---|
| Okta System Log | Okta Admin > Reports, or API `/api/v1/logs` | Okta console, curl | Sessions, factors, push events |
| Entra sign-in and audit logs | Entra admin center | KQL k2 | Sign-in network and new methods |
| DNS and proxy logs | SIEM | KQL k1, Sigma 01-02 | Who visited the lure domain |
| Telephony records | PBX or carrier | Provider export | Inbound call numbers and times |
| Lure page capture | Sandbox download | urlscan-style crawler, YARA | Kit markers and target IdP |

### IR queries and commands

```bash
# Okta: factor changes for one user in the last 24 hours (replace tenant and token)
curl -s -H "Authorization: SSWS $OKTA_TOKEN" \
  "https://<tenant>.okta.com/api/v1/logs?since=$(date -u -d '-24 hours' +%FT%TZ)&filter=actor.alternateId+eq+%22user@example.com%22+and+(eventType+sw+%22user.mfa%22)"
```

```kql
// Entra: new authentication methods in the last 24 hours
AuditLogs
| where TimeGenerated > ago(24h)
| where OperationName has_any ("security info", "authentication method")
| project TimeGenerated, OperationName, InitiatedBy, TargetResources
```

### Containment, eradication, recovery

Exit criteria: no active session for the user, no factor or device added after the call, and no further sign-ins from the same network. Do not tell the user to ignore the call without a callback to a known number, and do not rely on a passkey rollout without removing the rogue factors first.

### Recovery validation

Re-enrol factors in person or through verified helpdesk steps, then review sign-ins for seven days. Consider moving privileged users to phishing-resistant authenticators.

## IOCs

Full list in [iocs.csv](./iocs.csv). No IP, hash or phone number was published; the domains come from one AI-drafted secondary source and are sample indicators with `low` confidence.

| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| string | legal-<target>.com, legaldept-<target>.com, <target>.legal, <target>-legal.com | Lure naming patterns | medium | The Hacker News 2026-11-24 |
| string | NiceNIC, Spaceship, Tucows, NameSilo | Registrars (weak signal) | medium | The Hacker News 2026-11-24 |
| domain | legal-henryschein.com | Sample lure domain | low | Threadlinqs TL-2026-6730 |
| domain | henryschein-legal.com | Sample lure domain | low | Threadlinqs TL-2026-6730 |
| domain | law-henryschein.com | Sample lure domain | low | Threadlinqs TL-2026-6730 |
| domain | legal-lucidmotors.com | Sample lure (NetIQ-style page) | low | Threadlinqs TL-2026-6730 |
| domain | legal-pepsico.com | Sample lure domain | low | Threadlinqs TL-2026-6730 |
| domain | legal-cigna.com | Sample lure domain | low | Threadlinqs TL-2026-6730 |
| domain | legal-paychex.com | Sample lure domain | low | Threadlinqs TL-2026-6730 |
| domain | legal-amd.com | Sample lure domain | low | Threadlinqs TL-2026-6730 |
| domain | legal-autozone.com | Sample lure domain | low | Threadlinqs TL-2026-6730 |
| url | hxxp://incptbug3ziqym4rhgsj7h7hbpzt3v4ympcf42gsdb5haqq237fziaad[.]onion | INCEPTION leak site (claims unverified) | low | Threadlinqs TL-2026-6730 |

No CVE is involved: this is social engineering of the sign-in flow, so there is no CISA KEV entry for this case.

## Secondary findings

- **COLD RELIC (Russia-linked, formerly COLDRIVER) and Google Workspace:** Google GTIG via The Hacker News (2026-11-18) describes a Super Admin push-fatigue takeover, attacker passkeys and backup codes that survived password resets, and a second US organization compromised through an Entra account federated to Google Workspace. No indicators published; a good espionage candidate for a Monday.
- **Black Friday device-code lure:** Cofense via a secondary summary (2026-11-23) reports a German-language lure chained through Constant Contact, an Amazon S3 bucket and a workers.dev page that asks users to copy a code. The protocol is not confirmed; the primary was not read.
- **EvilTokens resurfaces:** GBHackers (2026-11-24) reports device-code lures moved to Bunny CDN after the September takedown; already covered in this repo by the ARToken / EvilTokens case.

## Pedagogical anchors

- A phone call can replace an exploit: the control that breaks it is a phishing-resistant authenticator, not user training alone.
- Domain naming patterns are durable; individual lure domains decay in days. Hunt the pattern with your own brand names.
- Post-takeover persistence in identity logs (a new factor or device within minutes) is a stronger signal than the lure itself.
- Leak-site claims are adversary marketing until the victim confirms them.

## What's in this folder

| File | Purpose | Link |
|---|---|---|
| README.md | This analysis. | [README.md](./README.md) |
| kill_chain.svg | Single-lane kill chain diagram. | [kill_chain.svg](./kill_chain.svg) |
| iocs.csv | Sample lure domains, patterns and leak-site address (low confidence). | [iocs.csv](./iocs.csv) |
| sigma/ | Four generic Sigma rules. | [sigma/](./sigma/) |
| kql/ | Three Defender XDR and Sentinel hunting queries. | [kql/](./kql/) |
| yara/ | Two generic YARA rules for captured pages. | [yara/](./yara/) |
| suricata/ | Four DNS and SNI leads. | [suricata/](./suricata/) |
| hunts/ | Three PEAK hunts. | [hunts/](./hunts/) |

## Sources

- [Okta Links ShinyHunters-Associated Vishing Group to New INCEPTION Data Leak Site - The Hacker News](https://thehackernews.com/2026/11/okta-links-shinyhunters-associated.html)
- [ShinyHunters-linked crew resurfaces on new leak site - Help Net Security](https://www.helpnetsecurity.com/2026/11/24/shinyhunters-inception-leak-site-okta/)
- [SSO Vishing Campaign Associated with Emerging Inception Data-Extortion Group - Threadlinqs TL-2026-6730](https://intel.threadlinqs.com/threat/TL-2026-6730)
- [Behind the scenes of a vishing operation - Okta (background)](https://www.okta.com/blog/threat-intelligence/behind-the-scenes-of-a-vishing-operation/)
- [Russian COLD RELIC Hackers Use Stolen Google Workspace Data - The Hacker News](https://thehackernews.com/2026/11/russian-cold-relic-hackers-use-stolen.html)
- [Black Friday phishing campaign TL-2026-6716 - Threadlinqs](https://intel.threadlinqs.com/threat/TL-2026-6716)
- [EvilTokens phishing infrastructure resurfaces - GBHackers](https://gbhackers.com/eviltokens-phishing-infrastructure/)
