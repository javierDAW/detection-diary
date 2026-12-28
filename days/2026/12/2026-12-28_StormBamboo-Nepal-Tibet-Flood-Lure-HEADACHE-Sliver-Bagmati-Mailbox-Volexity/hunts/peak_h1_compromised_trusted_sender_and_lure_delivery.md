# PEAK hunt H1 - Lure mail from a trusted but compromised sender, with a link to an archive on a real site

> Limits: derived from Volexity reporting (Charlie Gardner and Paul Rascagneres, 2026-12-10) and coverage by The Hacker News, Dark Reading and SecurityOnline. The address of the abused Bagmati mailbox and the exact subjects are not in the material used here, so the generic parts of this hunt are low confidence. Volexity publishes hashes and YARA rules in its threat-intel repository, but they could not be retrieved. Queries were not run on real telemetry.

## Prepare

**Hypothesis.** A user received mail from a genuine government or partner mailbox that StormBamboo controls. The mail passes sender authentication and asks for urgent help, for example to verify Tibetan casualties and missing persons after the floods of 2026-08-26. It links to an archive on a real, compromised website or carries a Word resume. Mail logs then show a first-time or unusual sender, an archive link on a host that has nothing to do with the sender, and a click.

**ATT&CK.** T1586.002 (Compromise Accounts: Email Accounts), T1584.006 (Compromise Infrastructure: Web Services), T1566.002 (Spearphishing Link), T1566.001 (Spearphishing Attachment).

**Data sources.**
- Defender XDR `EmailEvents`, `EmailAttachmentInfo`, `EmailUrlInfo` and `UrlClickEvents` (`kql/k2_stormbamboo_email_senders_attachments_and_urls.kql`).
- Mail gateway with attachment YARA scanning, the control that Volexity recommends (`yara/stormbamboo_headache_sliver_artifacts.yar`).
- Proxy logs with full URL, and Suricata sid 3185000005 where HTTP is visible.

**Scope window.** 2026-03-26 (first reported campaign) to today, as far as retention allows; the flood sample was seen on 2026-09-02. Start with users who work on Tibet, Nepal, Taiwan or human rights, and with shared contact mailboxes.

## Execute

**Method.**
1. Run `kql/k2`. Review Priority 1, then 2. Priority 3 rows are context only.
2. Search for the pattern without published names. Keep mail with an archive link where sender and link host differ:

```kql
// Author: Jarmi
// Low confidence: archive link on a host unrelated to the sender domain, sender new to the organization
let archive = @"(?i)\.(tar\.gz|tgz|zip|rar|7z)($|[?#])";
let known = EmailEvents
    | where Timestamp between (ago(30d) .. ago(7d)) and EmailDirection == "Inbound"
    | distinct SenderFromAddress;
EmailUrlInfo
| where Timestamp > ago(7d) and Url matches regex archive
| project NetworkMessageId, Url, UrlDomain
| join kind=inner (EmailEvents
    | where Timestamp > ago(7d) and EmailDirection == "Inbound" and DeliveryAction == "Delivered"
    | project Timestamp, NetworkMessageId, SenderFromAddress, SenderFromDomain, RecipientEmailAddress, Subject) on NetworkMessageId
| where SenderFromAddress !in~ (known)
| where not(UrlDomain endswith SenderFromDomain)
| summarize FirstSeen = min(Timestamp), Recipients = dcount(RecipientEmailAddress), Subjects = make_set(Subject, 5), Urls = make_set(Url, 5)
    by SenderFromAddress, UrlDomain
| order by Recipients desc
```

3. Repeat step 2 for senders on government domains, with the `known` filter removed. A hijacked mailbox may already be a known contact.
4. Check who clicked. A delivered mail is exposure; a click plus a download is a lead for H2:

```kql
// Author: Jarmi
UrlClickEvents
| where Timestamp > ago(30d)
| where url_decode(Url) contains "Information on the deceased" or Url has_any ("blog.tibetanmonasteries.com", "file.tibetanmonasteries.com", "cdn.cloudshare.sbs", "hr.aiimsraipur.edu.in")
| project Timestamp, AccountUpn, ActionType, Url, IsClickedThrough, NetworkMessageId
| order by Timestamp desc
```

5. Scan stored attachments with the YARA file. Configure the scanner to unpack DOCX files, because the OLE object is compressed inside the document. The reported object was `oleObject1.bin`, 1.74 MB.

## Act

**Expected benign.**
- Public offices and relief groups that share archives through third-party file hosts.
- Newsletters and tender notices with ZIP links on another domain.
- Genuine mail from the hospital, government and company domains named in the report. The same applies to the compromised Indian sites, which are real public services.
- Word documents over 1 MB with embedded objects (YARA rule 2 is noisy by design).

**Escalation.**
- Escalate at once on a published sender address, the flood archive name, or a link to a campaign host.
- Search for the same message across all mailboxes, remove it, and list every recipient and click.
- Tell the real owner of the abused mailbox or website through a separate channel, not by reply to the mail.
- If a user downloaded or opened the archive, continue with H2 on that device.
- Do not block a compromised site for good. Block the exact link and review the block later.

## Knowledge

SPF, DKIM and DMARC prove which domain sent a mail, not who controls the mailbox. With a hijacked account every check passes, so the useful signals are the unusual request, the mismatch between sender and link host, and the archive type. Disaster lures work because urgency is plausible: agree on a call-back step for casualty and missing person requests before the next event.
