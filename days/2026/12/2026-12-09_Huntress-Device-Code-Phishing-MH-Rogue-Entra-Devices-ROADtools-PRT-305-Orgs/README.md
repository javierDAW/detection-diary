---
date: 2026-12-09
title: "Huntress: device-code phishing registers 468 rogue Windows devices in 305 Entra tenants and mints Primary Refresh Tokens that survive password resets"
clusters: ["Unattributed (device-code phishing with ROADtools / GraphSpy tradecraft)"]
cluster_country: "Unattributed"
techniques_enterprise: [T1566, T1078.004, T1528, T1550.001, T1098.005, T1090.002, T1583, T1588.002]
techniques_ics: []
platforms: [cloud-multi]
sectors: [cross-sector]
category: identity-cloud
---

# Huntress: device-code phishing registers 468 rogue Windows devices in 305 Entra tenants and mints Primary Refresh Tokens that survive password resets

## TL;DR

Huntress reported on 2026-12-03 an ongoing device-code phishing campaign that, during November 2026, registered 468 attacker-controlled Windows devices tied to 326 identities in 305 organizations' Microsoft Entra ID tenants. The lure is a fake Adobe-protected NDA that sends the victim to the legitimate Microsoft device login page; the attacker then redeems the tokens with a Python script from a datacenter IP, registers a device (ROADtools defaults: build `10.0.19041.928`, names `MH-` + 16 hex) and obtains a Primary Refresh Token (PRT). The PRT keeps working after a password reset and can satisfy Conditional Access rules that require a registered device, giving access to Exchange, SharePoint and OneDrive for data theft. No actor is named. Today it matters because the persistence object is a device record, not a password or a session, and most responders still stop at "reset the password and revoke sessions".

## Attribution and confidence

- **Cluster:** unattributed. Huntress tracks three related operations (A, B, C) by device naming and tooling and does not tie them to a named actor.
- **Vendor / date:** Huntress, 2026-12-03 (blog `device-code-phishing-m365-registrations`); corroborated by BleepingComputer (2026-12-03), Help Net Security (2026-12-04) and The Register (2026-12-04).
- **Confidence:** high for the technique and the device fingerprints (published by the vendor with counts); none for attribution.

| Overlap | Observation | Weight |
|---|---|---|
| Microsoft Storm-2372 (Feb 2025) | Same device-code + Authentication Broker + PRT registration pattern; Huntress explicitly does not tie the campaign to Storm-2372 | Technique overlap only |
| ROADtools (public) | Default build `10.0.19041.928`, default `DESKTOP-` + 8 names, `Dsreg/10.0` registration user agent | Tooling, widely available |
| GraphSpy (public) | Operation C default name `GraphSpy-Device` | Tooling, low confidence |
| Tycoon2FA, Greatness, Kali365 | Named in press coverage as related PhaaS kits, not as this campaign's infrastructure | Context only |

**Genealogy in this repo:** [2026-07-22 ARToken / EvilTokens](../../07/2026-07-22_ARToken-EvilTokens-BEC-DeviceCode-InboxRule-PhaaS/README.md) (device-code PhaaS feeding BEC) and [2026-10-28 Huntress token spray and replay](../../10/2026-10-28_Huntress-M365-Token-Spray-and-Replay-1337-Services-Rogue-Entra-Devices-MFA-Wipe-BEC-Inbox-Rules/README.md) (rogue Entra devices after token replay). This case differs in the entry vector (device code, not spray/replay) and in the automation fingerprint (ROADtools defaults, five scripted redemption IPs).

## Kill chain — summary table

| Stage | MITRE | Detail |
|---|---|---|
| 1. Infrastructure | T1583, T1588.002 | Rotating datacenter IPs for scripted redemption; residential proxies (DataImpulse, Oxylabs, NodeMaven, IPRoyal, Shifter) for the phishing-stage sign-ins; ROADtools / GraphSpy |
| 2. Lure | T1566 | Fake Adobe-protected NDA from a named sender with Microsoft and Adobe branding; the victim is told to authenticate |
| 3. Device-code approval | T1528 | Victim types an attacker-generated code on the legitimate Microsoft device login page; first sign-ins show `AADSTS50199` for the Microsoft Authentication Broker app |
| 4. Token redemption | T1550.001, T1078.004 | Python script (`python-requests/2.32.5`) redeems access and refresh tokens from a different IP (Poland in the Huntress sample) |
| 5. Device registration | T1098.005 | New Windows device registered (`MH-` + 16 hex, build `10.0.19041.928`, no hardware IDs); PRT obtained |
| 6. Persistence and access | T1078.004 | PRT survives password reset and can satisfy "registered device" Conditional Access; Azure AD, Office, Exchange, SharePoint, OneDrive |
| 7. Objective | T1114 (reported) | Data theft; inbox rules and extra MFA methods are the reviews Huntress recommends |

![Device-code phishing kill chain](./kill_chain.svg)

Left lane is the victim tenant (sign-in logs, audit logs, device list); right lane is attacker operations (lure, scripted redemption, ROADtools registration). Detection anchors are the `AADSTS50199` plus device-code sign-in, the scripted user agent switch, and the device-registration audit record with the ROADtools build.

## Stage-by-stage detail

### 1. Infrastructure

Five datacenter IPs handled scripted redemption in sequence (Huntress table, aged indicators):

```text
181.214.147.42   BK Customers        16 days  51 accounts  49 orgs
92.62.251.249    FREAKHOSTING LTD     8 days  95 accounts  89 orgs
37.252.11.196    Artnet Sp. z o.o.    4 days  79 accounts  73 orgs
146.103.38.149   BK Customers         5 days  81 accounts  78 orgs
193.109.193.166  Datacamp Limited  ongoing  60 accounts  54 orgs
```

IPs 1 and 4 sat in two lease blocks assigned to the same hosting customer on 2026-10-07; that lease ended 2026-11-09 and IP 3 appeared less than two hours later. Totals: 361 accounts in 337 organizations, 1,186 failed and 197 successful sign-ins. Phishing-stage sign-ins used residential proxy exits (mostly US and UK broadband); no exit IP hit more than two victims, so IP blocklists do not work for that stage. MITRE: T1583, T1588.002.

### 2. Lure and device-code approval

The lure impersonates an Adobe-protected NDA. The victim lands on the real Microsoft device login page and enters the attacker's code. The first sign-ins show `AADSTS50199` (CMSI interrupt) for the Microsoft Authentication Broker app. MITRE: T1566, T1528.

### 3. Token redemption

An automated script redeems the tokens from a different IP:

```text
User-Agent: python-requests/2.32.5
```

Operation B also used `python-requests/2.34.2` and headless Chrome on Linux. Huntress lists further scripted clients as IOCs: `python-httpx`, `node`, `node-fetch`, `undici`, `axios`. In non-interactive sign-in logs the signal is a switch from a normal browser user agent to one of these. MITRE: T1550.001, T1078.004.

### 4. Device registration and PRT

The registration user agent is `Dsreg/10.0 (Windows 10.0.19041.928)`. Audit log fields Huntress used: device name, reported Windows build, join type, hardware identifiers, owning account.

| Op | Device names | Tooling | Confidence |
|---|---|---|---|
| A | `^MH-[0-9A-F]{16}$` (example `MH-51FB898341CEA47A`) and `DESKTOP-` + 8 chars | ROADtools build 10.0.19041.928, `python-requests/2.32.5`; IPs 3 to 5 registered both sets, 13 times within 10 minutes | High (`MH-`), moderate (`DESKTOP-`) |
| B | username + domain + 8 hex, then `DESKTOP-` + 6 chars within 28 minutes | ROADtools 10.0.19041.928, second device 10.0.19045.2006, headless Chrome on Linux, `python-requests/2.34.2`; same 13 accounts | High |
| C | `Device-` + 8 hex, `GraphSpy-Device` | GraphSpy or similar, build 10.0.26100, datacenter IPs | Low |

Forty-six `MH-` names appeared in more than one organization; one name appeared in 24 organizations over 10 days. MITRE: T1098.005.

### 5. Persistence and access

The registered device receives a PRT. Huntress quote: "A password reset alone doesn't remove the access; the device has to be deleted." The PRT can satisfy Conditional Access that requires a registered device. Reported access: Azure AD, Microsoft Office, then OneDrive, SharePoint and Exchange. Sample timing: device registered 02:39:15 UTC, Defender incident 02:44:19 UTC. Activity was mostly on weekdays. Only 36 affected organizations had Defender connected to Huntress; those held 47 victims and Defender raised an incident for 25.

## Detection strategy

### Telemetry that matters

- Entra **audit logs** (`AuditLogs`): "Register device" / "Add device" with device name, build, join type, hardware IDs, owner.
- Entra **sign-in logs** (`SigninLogs`, `AADNonInteractiveUserSignInLogs`): `authenticationProtocol` device code, Microsoft Authentication Broker app, `AADSTS50199`, user agent, IP.
- `OfficeActivity` for `New-InboxRule` / `Set-InboxRule` after registration.
- Defender XDR / Entra alerts: "User session compromised by device code phishing (attack disruption)", "Suspicious Entra device join or registration", "Possible use of a stolen session cookie".
- Network sensors see very little: phishing and redemption never cross your perimeter.

### Detection coverage

| Engine | File | Logic |
|---|---|---|
| Sigma | [01_entra_device_registration_roadtools_default_build.yml](./sigma/01_entra_device_registration_roadtools_default_build.yml) | Device registration reporting build 10.0.19041.928 or the Dsreg user agent |
| Sigma | [02_entra_device_name_campaign_patterns.yml](./sigma/02_entra_device_name_campaign_patterns.yml) | Device names `MH-` + 16 hex, `Device-` + 8 hex, `GraphSpy-Device` |
| Sigma | [03_entra_signin_device_code_auth_broker_scripted_client.yml](./sigma/03_entra_signin_device_code_auth_broker_scripted_client.yml) | Device-code flow for the Authentication Broker with a scripting user agent |
| Sigma | [04_roadtools_roadtx_device_registration_cli.yml](./sigma/04_roadtools_roadtx_device_registration_cli.yml) | roadtx / roadrecon command lines on an endpoint (low confidence, generic) |
| KQL | [k1_auditlogs_rogue_device_registration_fingerprint.kql](./kql/k1_auditlogs_rogue_device_registration_fingerprint.kql) | Scored AuditLogs fingerprint including the two-device Operation B pattern |
| KQL | [k2_device_code_auth_broker_then_scripted_redemption.kql](./kql/k2_device_code_auth_broker_then_scripted_redemption.kql) | Phishing sign-in followed by scripted redemption from another IP within 2 hours |
| KQL | [k3_post_registration_ua_switch_and_inbox_rules.kql](./kql/k3_post_registration_ua_switch_and_inbox_rules.kql) | Scripted user agent or new inbox rules within 7 days of a registration |
| YARA | [huntress_device_code_phishing_roadtools_registration_artifacts.yar](./yara/huntress_device_code_phishing_roadtools_registration_artifacts.yar) | 2 rules: Dsreg string heuristic; campaign device names in exported logs |
| Suricata | [device_code_phishing_roadtools_redemption_infra.rules](./suricata/device_code_phishing_roadtools_redemption_infra.rules) | 5 sids: aged redemption IPs and scripted user agents (TLS inspection needed for 3 to 5) |

### Threat hunting hypotheses

- **H1** (PEAK): rogue device registrations carry a ROADtools fingerprint — [peak_h1](./hunts/peak_h1_rogue_entra_device_registration_fingerprint.md).
- **H2**: a device-code sign-in for the Authentication Broker is followed by a scripted redemption from another IP — [peak_h2](./hunts/peak_h2_device_code_lure_to_scripted_token_redemption.md).
- **H3**: access continues after a password reset because a PRT-bearing device survives — [peak_h3](./hunts/peak_h3_prt_persistence_after_password_reset.md).

## Incident response playbook

### First 60 minutes (triage)

1. Identify the user from the Defender or Entra alert; open their device list and sign-in logs.
2. Find devices registered by the account in the last 30 days; flag names `MH-` + 16 hex, `Device-` + 8 hex, `GraphSpy-Device`, builds 10.0.19041.928 / 10.0.19045.2006 / 10.0.26100 with no hardware IDs.
3. **Delete the rogue devices first** (a password reset alone does not remove the PRT).
4. Revoke the user's refresh tokens and sessions; then reset credentials.
5. Review MFA methods, inbox rules and OAuth consents on the account.
6. Pivot on the five redemption IPs and the scripted user agents across the tenant.
7. Scope: count other accounts with the same device-code sign-in pattern.

### Artifacts to collect

| Artifact | Path | Tool | Why |
|---|---|---|---|
| Entra audit log (device registration) | Entra admin center / `AuditLogs` | KQL, Graph | Device name, build, join type, owner, time |
| Sign-in logs (interactive and non-interactive) | `SigninLogs`, `AADNonInteractiveUserSignInLogs` | KQL | Device-code flow, UA switch, IPs |
| Device inventory | `Get-MgDevice` | Microsoft Graph PowerShell | Live rogue devices and approximate registration time |
| Mailbox rules and audit | `OfficeActivity` / Exchange | KQL, `Get-InboxRule` | Post-access collection or BEC setup |
| MFA methods | Entra user authentication methods | Graph | Attacker-added methods |

### IR queries and commands

```powershell
# Author: Jarmi
Connect-MgGraph -Scopes "Device.Read.All","AuditLog.Read.All"
Get-MgDevice -All | Where-Object { $_.DisplayName -match '^MH-[0-9A-F]{16}$' -or $_.DisplayName -eq 'GraphSpy-Device' } |
  Select-Object DisplayName, Id, OperatingSystemVersion, TrustType, ApproximateLastSignInDateTime, RegistrationDateTime
```

```kql
// Author: Jarmi
AuditLogs
| where TimeGenerated > ago(30d) and OperationName in ("Register device","Add device")
| where tostring(TargetResources) matches regex @"MH-[0-9A-F]{16}" or tostring(TargetResources) has "10.0.19041.928"
| project TimeGenerated, OperationName, InitiatedBy, TargetResources
```

### Containment, eradication, recovery

- **Exit criteria:** no rogue device remains in the tenant; sessions revoked; credentials rotated; MFA methods and inbox rules reviewed; Conditional Access blocks device-code flow where it is not needed.
- **Do NOT:** stop at a password reset; assume revoked sessions remove a PRT; block only the five IPs (decaying, and the phishing stage uses residential proxies).

### Recovery validation

Re-run the hunt queries for 14 days after cleanup; confirm no new `Register device` events for the account from scripted user agents; confirm device-code sign-ins are blocked by policy.

## IOCs

Full list in [iocs.csv](./iocs.csv). No CVE is involved, so no KEV cross-reference applies. Indicators below decay (hosting leases ended or rotated).

| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| ipv4 | 181.214.147.42 | Scripted token redemption IP (BK Customers), 16 days | medium | Huntress 2026-12-03 |
| ipv4 | 92.62.251.249 | Scripted token redemption IP (FREAKHOSTING LTD), 8 days | medium | Huntress 2026-12-03 |
| ipv4 | 37.252.11.196 | Scripted token redemption IP (Artnet Sp. z o.o.), 4 days | medium | Huntress 2026-12-03 |
| ipv4 | 146.103.38.149 | Scripted token redemption IP (BK Customers), 5 days | medium | Huntress 2026-12-03 |
| ipv4 | 193.109.193.166 | Scripted token redemption IP (Datacamp Limited), ongoing at publication | medium | Huntress 2026-12-03 |
| string | python-requests/2.32.5 | User agent of scripted sign-ins (Operation A) | high | Huntress 2026-12-03 |
| string | Dsreg/10.0 (Windows 10.0.19041.928) | ROADtools device registration user agent | high | Huntress 2026-12-03 |
| string | 10.0.19041.928 | ROADtools default Windows build reported by rogue devices | high | Huntress 2026-12-03 |
| string | MH-51FB898341CEA47A | Rogue device name seen in 24 organizations | high | Huntress 2026-12-03 |
| string | MH-AD72DAD766A59028 | Rogue device name seen in 18 organizations | high | Huntress 2026-12-03 |
| string | MH-4AE06D5094ABCAD7 | Rogue device name seen in 17 organizations | high | Huntress 2026-12-03 |
| string | MH-F80EA97CA5FB3E90 | Rogue device name seen in 14 organizations | high | Huntress 2026-12-03 |
| string | GraphSpy-Device | Operation C default device name | low | Huntress 2026-12-03 |
| string | AADSTS50199 | First sign-in error for the Authentication Broker in the phishing stage | medium | Huntress 2026-12-03 |
| note | No CVE, no KEV | Identity-plane abuse of the device code flow; no vulnerability involved | high | Huntress 2026-12-03 |

## Secondary findings

- **Residential proxies defeat IP blocklists.** Huntress saw no phishing-stage exit IP used against more than two victims (DataImpulse, Oxylabs, NodeMaven, IPRoyal, Shifter named). Detection has to key on flow and device attributes, not source IP.
- **Defender coverage gap.** Only 36 of the affected organizations had Defender connected to Huntress; Defender raised an incident for 25 of 47 victims there. Attack disruption helps but is not complete.
- **Kali365 lures (Push Security, via press).** Press coverage links Kali365 to fake OpenAI and SpaceX event invitations; this is context for the device-code PhaaS ecosystem, not part of the Huntress campaign.

## Pedagogical anchors

- A device record is a credential. Deleting the device, not resetting the password, removes a PRT-based foothold.
- Tool defaults are detections: ROADtools' hardcoded build and `Dsreg/10.0` user agent identify hundreds of unrelated intrusions.
- Block what you do not use: device-code flow can be blocked with Conditional Access (Entra ID P1 or higher) for most tenants.
- Registration controls matter: require MFA for device registration and cap devices per user.
- Network sensors are blind to identity-plane campaigns; the control is Entra audit and sign-in telemetry.

## What's in this folder

| File | Purpose | Link |
|---|---|---|
| README.md | This case write-up. | [README.md](./README.md) |
| kill_chain.svg | Two-lane kill chain diagram (template A). | [kill_chain.svg](./kill_chain.svg) |
| sigma/ | 4 Sigma rules for Entra audit/sign-in logs and roadtx command lines. | [sigma](./sigma/) |
| kql/ | 3 KQL hunts for Sentinel / Defender XDR. | [kql](./kql/) |
| yara/ | 2 YARA heuristics (low and medium confidence). | [yara](./yara/) |
| suricata/ | 5 Suricata sids (weak network coverage, documented). | [suricata](./suricata/) |
| hunts/ | 3 PEAK hunts. | [hunts](./hunts/) |
| iocs.csv | Full indicator list. | [iocs.csv](./iocs.csv) |

## Sources

- [Huntress: device code phishing M365 registrations](https://www.huntress.com/blog/device-code-phishing-m365-registrations)
- [BleepingComputer: Device-code phishing campaign plants rogue devices in 305 Entra tenants](https://www.bleepingcomputer.com/news/security/device-code-phishing-campaign-plants-rogue-devices-in-305-entra-tenants/)
- [Help Net Security: Hackers plant rogue devices in Microsoft Entra ID across 305 organizations](https://helpnetsecurity.com/2026/12/04/microsoft-entra-id-device-code-phishing)
- [The Register: Microsoft 365 phishers make themselves at home](https://www.theregister.com/security/2026/12/04/microsoft-365-phishers-make-themselves-at-home-in-hundreds-of-corporate-networks/5314595)
- [Start with Identity: 468 rogue devices in 305 Entra tenants](https://startwithidentity.com/blog/2026-12-03-device-code-phishing-campaign-registered-468-rogue-devices-in-305-entra-tenants/)
