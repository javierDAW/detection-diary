---
date: 2026-12-30
title: "AWS CloudWatch DKIM replay: a genuinely signed alert that carries a PayPal callback number"
clusters: ["Unattributed"]
cluster_country: "Unknown"
techniques_enterprise: [T1583.001, T1583, T1672, T1566.004, T1219]
techniques_ics: []
platforms: [cloud-multi]
sectors: [education, manufacturing, construction, finance, healthcare, technology]
category: identity-cloud
---

# AWS CloudWatch DKIM replay: a genuinely signed alert that carries a PayPal callback number

## TL;DR

KnowBe4 Threat Lab (2026-12-16) describes a campaign that ran from 2026-10-05 to 2026-11-20 against more than 200 organizations, mostly in education, manufacturing and construction. The operators wrote the lure into the free-text name of their own AWS CloudWatch alarm, subscribed mailboxes in their own Microsoft 365 tenants, let AWS sign the alert, and forwarded the unchanged message to victims. Because the body never changes, the original `aws.com` and `amazonses.com` DKIM signatures still validate, and SPF, DMARC and ARC all pass. The message has no link and no attachment: its only payload is a fake PayPal charge and a phone number. The case matters today because every email authentication check says "pass" while the real attack moves to a phone call that no mail gateway sees.

## Attribution and confidence

- **Cluster:** unattributed. KnowBe4 names no actor, no aliases and no country.
- **Vendor and date:** KnowBe4 Threat Lab (Louis Tiley, Emily Hanlon), 2026-12-16. Secondary summary: Cybersecurity Insiders, 2026-12-25. Generic replay advice: AWS Security Blog, 2026-11-02 (it does not mention CloudWatch).
- **Confidence:** `high` that the technique and the observed authentication results are as described (single vendor, with the mechanism and the indicators published); `low` on attribution (none offered); `low` on what happens after the call (reported as possible, no tool or outcome named).

| Overlap | Observation |
|---|---|
| Earlier DKIM replay | KnowBe4 warned about DKIM replay in 2026-02 and Abnormal described a Google-branded case in 2025-04; those are different campaigns and operators are not linked. |
| Mimecast, March 2026 | Callback phishing that used genuine Amazon password-recovery notifications through Amazon SES. Same family of idea (trusted sender infrastructure plus a phone number); no link to this operator is published. |
| Repo cases | No case in this repo covers DKIM replay. `2026-10-20_SRG-Sleepless-Threat-Leaked-Chats-Vishing-Physical-Agents-3CX` covers callback phishing from the vishing side. |

## Kill chain — summary table

| Stage | MITRE | Detail |
|---|---|---|
| Prepare infrastructure | T1583.001 | About 25 throwaway domains registered 2026-06-03 to 2026-07-01, each tied to its own Microsoft 365 tenant; more registered during the campaign. |
| Create subscribers | T1583 | Numbered mailboxes at the new domains (`[word][number]@[new domain]`), 20 to 45 in the busiest setups. |
| Write the lure | T1672 | A CloudWatch alarm whose name field holds the fake PayPal text; CloudWatch pastes it word for word into its template. |
| Obtain a signed message | T1672 | The mailboxes subscribe to the alarm; the alarm is triggered; AWS sends a DKIM-signed alert (`d=aws.com`, `d=amazonses.com`). |
| Replay to victims | T1566.004 | The unchanged alert is forwarded through the attackers' Microsoft 365 tenants to victim lists; reported in the inbox within three hours. |
| Callback | T1566.004 | The victim calls the number in the lure (voice phishing). 25 numbers, 72% used only one or two days. |
| Possible follow-on | T1219 | A human or an AI voice agent may seek credentials, MFA codes, a payment, or a remote access tool. The source names none and does not say this was observed. |

![AWS CloudWatch DKIM replay kill chain](./kill_chain.svg)

The left lane follows the mail as the victim's systems see it: every authentication check passes for a reason that has nothing to do with the author of the lure, then the victim picks up the phone. The right lane is the operator's preparation: domains, tenants, the alarm and the unchanged forward. Detection anchors sit where the replay leaves a trace (a recipient that is not the real subscriber, a phone number inside an alert-style message) because authentication results cannot help.

## Stage-by-stage detail

### 1. Infrastructure and subscribers (T1583.001, T1583)

KnowBe4 identified 25 domains registered between 2026-06-03 and 2026-07-01, so preparation began months before the first mail; more domains appeared during the campaign and the newest was three days old at publication time. Each domain is tied to its own Microsoft 365 tenant. Mailboxes follow a `[word][number]@[new domain]` pattern, 20 to 45 per busy workspace. These are mail domains, not web servers.

### 2. The alarm carries the lure (T1672)

The attackers created their own CloudWatch alarm. The alarm name is a free text field and CloudWatch inserts it word for word into its notification template. The lure therefore sits inside AWS's own message. KnowBe4 reports the alert text begins with an Amazon account login event and a "PayPal charge of $637.52", then tells the reader to contact PayPal at a phone number if the purchase is not recognized. The amount varied per target, which KnowBe4 says lets the operators trace which organizations reacted.

> Not in the sources: the exact subject format, the From display name, any `X-Amz-*` header, Message-ID values, SNS subscription details, or the tenant names.

### 3. Signing and replay (T1672, T1566.004)

The attacker mailboxes subscribed to the alarm and the alarm was triggered, so AWS signed the alert once. The attackers then forwarded the message unchanged to victim lists. Authentication results as reported:

```text
SPF   pass  - evaluated against the attacker's SRS envelope domain, which authorizes all of Microsoft 365
DKIM  pass  - original d=aws.com / d=amazonses.com signatures intact, body hash unchanged, no x= expiry
DMARC pass  - aligns through DKIM because d=aws.com matches the From
ARC   pass  - Microsoft seals each hop; the chain is intact, which does not make the sender trustworthy
Microsoft filtering: SCL:1 (reported)
```

AWS's own advice (2026-11-02) frames this as "abuse of reputation and reach, not content forgery": a valid signature keeps validating wherever the message travels, and DMARC passes even at `p=reject`. One visible sign in the replayed mail is a footer naming an attacker-controlled `onmicrosoft.com` mailbox as the subscribed recipient, which shows the reader is not the original CloudWatch subscriber.

### 4. The callback (T1566.004)

There is no link and no attachment (payload-free). KnowBe4 counted 31 lure variants and 25 callback numbers; 72% of the numbers were used for one or two days. Both tenants pushed the US number `1-810-627-8360` (area code 810, not toll-free). 87% of organizations in the latest wave had been targeted earlier. Sector split for 2026-10-17 to 2026-11-20 (91% of campaign emails): education 29% (2.1 times the average mail per targeted organization), manufacturing 14%, construction 9%, financial services 5%, healthcare and pharmaceuticals 5%, technology 4%.

### 5. After the call (T1219, reported as possible)

KnowBe4 says a skilled social engineer or "a conversational AI voice agent" may try to extract credentials, obtain MFA codes, run payment fraud, or get the victim to install remote access tools. No tool is named and no host artifact is published, so the rules in this case do not claim to detect that stage; hunt H3 is a generic, low-confidence check.

## Detection strategy

### Telemetry that matters

- **Mail trace / Defender `EmailEvents`:** `SenderFromDomain`, `SenderMailFromDomain`, `AuthenticationDetails`, `Subject`, `UrlCount`, `AttachmentCount`, recipient. Advanced hunting keeps 30 days, and the campaign ended 2026-11-20, so the published window is already outside it; use the mail archive or message trace export.
- **Raw message headers:** `DKIM-Signature` (`d=`), `Authentication-Results`, ARC headers, the footer recipient.
- **DNS and mail relay logs:** lookups and SMTP sessions involving the 25 published domains.
- **Phone and help desk records:** the only place the callback is visible; the mail gateway never sees it.
- **Entra / identity audit and endpoint process creation:** for H3, after any reported call.

### Detection coverage

| Engine | File | Logic |
|---|---|---|
| Sigma | `sigma/01_aws_dkim_replay_dns_query_published_domains.yml` | DNS query for any of the 25 published domains (exact and subdomain). Medium. |
| Sigma | `sigma/02_aws_dkim_replay_mail_published_domain_or_callback_number.yml` | Published domain in envelope sender or recipient, or the callback number in the subject. Medium. |
| Sigma | `sigma/03_aws_from_domain_with_foreign_envelope_domain.yml` | `aws.com` From with DMARC pass but a non-AWS envelope domain. Low; honest forwarders look the same. |
| Sigma | `sigma/04_aws_sender_subject_with_payment_lure_text.yml` | AWS sender with PayPal or charge text in the subject. Low. |
| KQL | `kql/k1_aws_dkim_replay_published_domains_and_callback_number.kql` | Published domains and the number in `EmailEvents`, with a Signal column. |
| KQL | `kql/k2_aws_sender_payload_free_callback_lure.kql` | Payload-free AWS-sender mail scored on phone number, payment text and foreign envelope domain. |
| KQL | `kql/k3_remote_access_tool_start_after_aws_callback_mail.kql` | Remote access tool start within 2 hours of such mail; the tool list is a placeholder. |
| YARA | `yara/aws_cloudwatch_dkim_replay_callback_phishing_2026.yar` | Saved messages: number plus PayPal; AWS DKIM plus relay domain; broad hunt. Compiled and tested on synthetic text only. |
| Suricata | `suricata/aws_cloudwatch_dkim_replay_relay_domains_2026.rules` | Three DNS rules for the 25 domains and one plaintext SMTP rule for the number (sids 9180000001-9180000004). Not tested in an engine. |

Nothing here has run on real data. Sigma rules 02 to 04 use `product: m365`, `service: emailevents`, a local service name with Defender column names, because the repo has no standard email logsource.

### Threat hunting hypotheses

- **H1** (`hunts/peak_h1_aws_signed_mail_recipient_and_envelope_mismatch.md`): AWS-signed mail reaches users whose real recipient or footer mailbox is not an internal CloudWatch subscriber.
- **H2** (`hunts/peak_h2_payload_free_mail_with_rotating_callback_numbers.md`): payload-free mail contains phone numbers that rotate within days.
- **H3** (`hunts/peak_h3_account_and_remote_access_changes_after_callback.md`): an account or device change follows a callback within 24 hours. Generic, low confidence.

## Incident response playbook

### First 60 minutes (triage)

1. Collect the message as `.eml` with full headers from the mailbox and from message trace, before purging it.
2. Ask recipients who read it whether anyone phoned the number; record who, when, and what was said or installed.
3. For each caller: reset the password, revoke sessions, review MFA methods and recent sign-ins, and check for any remote access tool installed that day.
4. Search the tenant for every recipient of the same message (number, domains, subject) and pull it.
5. Block the number at the phone system if you can, and warn the help desk.
6. If money was moved or promised, contact the bank immediately.

### Artifacts to collect

| Artifact | Path | Tool | Why |
|---|---|---|---|
| Original message with headers | mailbox / message trace export | Exchange admin, `Get-MessageTraceV2` | Shows `d=`, SPF/DMARC/ARC results and the footer recipient. |
| Phone and help desk logs | PBX / softphone / ticketing | PBX export | The only record of the callback. |
| Sign-in and audit logs | Entra ID | Entra portal, Graph | New sessions or MFA methods after the call. |
| Process and install events | endpoint EDR | EDR query | A remote access tool installed on the caller's machine. |

### IR queries and commands

```powershell
# Message trace for the published relay domains (Exchange Online). Output goes to the console.
Get-MessageTraceV2 -StartDate (Get-Date).AddDays(-10) -EndDate (Get-Date) |
  Where-Object { $_.SenderAddress -match 'fashionablestylish\.website|comprehensiveglobal\.shop|practicaluseful\.site' } |
  Select-Object Received, SenderAddress, RecipientAddress, Subject, Status
```

```kql
// Same idea in Defender XDR, last 30 days only. Placeholder: use your own mail archive for older data.
EmailEvents
| where Timestamp > ago(30d)
| where Subject has "1-810-627-8360" or SenderMailFromDomain has_any ("fashionablestylish.website", "comprehensiveglobal.shop")
| project Timestamp, SenderFromAddress, SenderMailFromDomain, RecipientEmailAddress, Subject
```

### Containment, eradication, recovery

Exit criteria: every recipient identified and the message removed; every person who called has been contacted, with credentials reset and sessions revoked; no unexplained remote access tool; no payment pending. Do **not** delete the mail before saving a copy with headers, and do **not** call the number in the lure (use the vendor's official contact). Do not treat a block on `aws.com` as a fix: the signing domain is legitimate.

### Recovery validation

Confirm no new MFA methods or sign-in locations for the affected users for 14 days; confirm the help desk script now asks callers whether a phone number from an email was used.

## IOCs

Full list in `iocs.csv`. Domains are historical (registered 2026-06-03 to 2026-07-01) and the campaign ended 2026-11-20; do not assume they are live.

| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| string | 1-810-627-8360 | US callback number pushed by both tenants | medium | KnowBe4 2026-12-16 |
| domain | fashionablestylish.website | Relay mailbox domain | medium | KnowBe4 2026-12-16 |
| domain | comprehensiveglobal.shop | Relay mailbox domain | medium | KnowBe4 2026-12-16 |
| domain | practicaluseful.site | Relay mailbox domain | medium | KnowBe4 2026-12-16 |
| domain | sophisticatedurbane.website | Relay mailbox domain | medium | KnowBe4 2026-12-16 |
| domain | literateeducated.site | Relay mailbox domain | medium | KnowBe4 2026-12-16 |
| domain | scholarlyacademic.site | Relay mailbox domain | medium | KnowBe4 2026-12-16 |
| domain | educativepractical.shop | Relay mailbox domain | medium | KnowBe4 2026-12-16 |
| domain | refinedevoloved.site | Relay mailbox domain | medium | KnowBe4 2026-12-16 |
| domain | definitiveaccurate.store | Relay mailbox domain | medium | KnowBe4 2026-12-16 |
| domain | brainyintelligent.space | Relay mailbox domain | medium | KnowBe4 2026-12-16 |
| domain | glowingluminous.online | Relay mailbox domain | medium | KnowBe4 2026-12-16 |
| domain | perspicaciouswise.site | Relay mailbox domain | medium | KnowBe4 2026-12-16 |
| string | d=aws.com / d=amazonses.com | Original DKIM signing domains of the replayed alert (legitimate domains: context, not a block list) | high | KnowBe4 2026-12-16 |
| string | onmicrosoft.com mailbox in footer | Attacker subscriber named in the footer | medium | KnowBe4 2026-12-16 |

**KEV:** no CVE is involved, so there is no `kev.md`. This is a protocol-trust abuse, not a software flaw.

## Secondary findings

- **KnowBe4 wider data:** from 2026-10-05 to 2026-11-15, 32% of phishing emails contained a phone number and payload-free phishing was 11.6% (8.9% in Q2 2026). Since late July about one in five phishing emails used a legitimate delivery service, and Amazon SES was the most abused (297,041 emails, 2026-07-27 to 2026-11-15).
- **Infoblox, 2026-12-10:** phishing infrastructure that used DNS-over-HTTPS to identify recipients' email providers and redirect them to live Microsoft or Google sign-in proxies (headline only; not verified here).
- **CyberScoop, 2026-12-24:** exposed ARTEX consoles recorded AI agents attacking US government targets; that case is covered in `2026-12-29`.

## Pedagogical anchors

- A passing DKIM, DMARC or ARC result proves who signed the message, not that the message was meant for you or is safe.
- DKIM signs content, not recipients: whatever a trusted sender can be made to say, a replay will carry.
- A payload-free email has nothing for a sandbox or URL scanner to find; the defence moves to the phone, the help desk and the user.
- Block lists built on sender reputation fail when the sender is a cloud provider you rely on; look for the mismatch (recipient, envelope, content) instead.
- Indicators here are throwaway: 72% of numbers lasted one or two days, so hunt the pattern, not only the value.

## What's in this folder

| File | Purpose | Link |
|---|---|---|
| README.md | This analysis. | [README.md](./README.md) |
| kill_chain.svg | Two-lane kill chain diagram. | [kill_chain.svg](./kill_chain.svg) |
| iocs.csv | Published domains, number and context. | [iocs.csv](./iocs.csv) |
| sigma/ | Four Sigma rules (DNS, mail, envelope mismatch, lure text). | [sigma/](./sigma/) |
| kql/ | Three KQL hunting queries. | [kql/](./kql/) |
| yara/ | YARA rules for saved messages. | [yara/](./yara/) |
| suricata/ | DNS and SMTP rules (sids 9180000001-9180000004). | [suricata/](./suricata/) |
| hunts/ | Three PEAK hunts H1 to H3. | [hunts/](./hunts/) |

## Sources

- [From Cloud Monitoring to Vishing: Unpacking an AWS DKIM Replay Campaign (KnowBe4 Threat Lab, 2026-12-16)](https://blog.knowbe4.com/aws-dkim-replay-callback-phishing-campaign)
- [AWS DKIM Replay Campaign Targets Over 200 Organizations With Callback Phishing Attacks (Cybersecurity Insiders, 2026-12-25)](https://www.cybersecurity-insiders.com/aws-dkim-replay-campaign-targets-over-200-organizations-with-callback-phishing-attacks/)
- [Phishing campaign used AWS platform to send authenticated emails (Security Boulevard, 2026-12)](https://securityboulevard.com/2026/12/phishing-campaign-used-aws-platform-to-send-authenticated-emails/)
- [Beyond DKIM key rotation: understanding email replay attacks (AWS Security Blog, 2026-11-02)](https://aws.amazon.com/blogs/security/beyond-dkim-key-rotation-understanding-email-replay-attacks/)
- [Amazon Password Reset Callback Campaign Exploits Legitimate Notification Infrastructure (Mimecast, 2026-04-07)](https://www.mimecast.com/threat-intelligence-hub/amazon-password-callback-campaign/)
