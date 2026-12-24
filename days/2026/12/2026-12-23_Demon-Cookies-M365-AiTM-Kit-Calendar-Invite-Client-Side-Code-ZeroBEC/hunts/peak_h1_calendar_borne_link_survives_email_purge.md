# PEAK hunt H1 - Phishing link that stays in the calendar after the email is removed

> Limits: based on ZeroBEC (2026-12-22). The document URL, the file hashes and the calendar structure are published. Sender and subject are not in our notes, so the hunt does not use them. Queries not run on real telemetry.

## Prepare

**Hypothesis.** If one of our users received the Demon Cookies lure, a calendar entry with the "Join the meeting" link may still exist after the email was purged, and its 15 minute reminder can bring the user back to the phishing page days later.

**ATT&CK.** T1566.001, T1566.002, T1204.001.

**Data sources.** Defender XDR `EmailEvents`, `EmailUrlInfo`, `EmailAttachmentInfo`, `CloudAppEvents`, `DeviceNetworkEvents`; exported `.eml` and `.ics` files; mailbox calendars through Microsoft Graph or eDiscovery. Content: `sigma/01`, `sigma/02`, `kql/k1`, `yara/demon_cookies_aitm_kit_2026.yar`.

**Scope window.** 2026-12-11 (first published email) to today. The published reminder was set for 2026-12-13.

## Execute

**Method.**

1. Run `kql/k1`. Keep every recipient, including messages later moved or deleted: `LatestDeliveryLocation` tells you about the email, not about the calendar entry.
2. Find ordinary inbound mail with the same shape: a calendar file plus a PDF from an external sender.

```kql
// Author: Jarmi
let ics = EmailAttachmentInfo | where Timestamp > ago(30d) | where FileName endswith ".ics" | distinct NetworkMessageId, RecipientEmailAddress;
let pdf = EmailAttachmentInfo | where Timestamp > ago(30d) | where FileName endswith ".pdf" | distinct NetworkMessageId, RecipientEmailAddress;
EmailEvents
| where Timestamp > ago(30d) and EmailDirection == "Inbound"
| join kind=inner ics on NetworkMessageId, RecipientEmailAddress
| join kind=inner pdf on NetworkMessageId, RecipientEmailAddress
| where SenderFromDomain !in~ ("<add_known_partner_domains>")
| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, DeliveryAction, LatestDeliveryLocation, NetworkMessageId
```

3. Unfold each exported calendar file before you search it. In the published invite the host and the path of the CONFERENCE link sit on two different lines, so a plain search misses the full URL.

```python
# Author: Jarmi
import re, sys
text = open(sys.argv[1], encoding="utf-8", errors="replace", newline="").read()
text = re.sub(r"\r?\n[ \t]", "", text)
for line in text.splitlines():
    if re.search(r"https?://|^TRIGGER", line, re.I):
        print(line)
```

4. For each recipient, look in the calendar itself, with an approved account and a documented reason. Check the event body, location and online meeting fields.

```powershell
# Author: Jarmi
Connect-MgGraph -Scopes 'Calendars.Read'
Get-MgUserCalendarView -UserId '<add_recipient_upn>' -StartDateTime '2026-12-11' -EndDateTime '2027-01-31' -All |
  Where-Object { ($_ | ConvertTo-Json -Depth 6) -match 'noacss\.pk|/dev/assets/hgh/esign' } |
  Select-Object Id, Subject, Start, IsReminderOn, ReminderMinutesBeforeStart
```

   Reading another user's calendar needs application permission or delegated access; `Calendars.Read` alone covers only the signed-in user.

5. Check who followed the link after the purge, not only on delivery day.

```kql
// Author: Jarmi
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has "noacss.pk" or RemoteUrl has "f1maimigp.com"
| project Timestamp, DeviceName, InitiatingProcessAccountUpn, InitiatingProcessFileName, RemoteUrl, RemoteIP
```

## Act

**Expected benign.** Real e-signature, webinar and booking services send calendar files with links, and some attach a PDF. Reminders 15 minutes before the start are a normal default. Neither is suspicious alone.

**Escalation.**
- Calendar entry with the published host or path: remove it, warn the user, and open a phishing case for every recipient.
- Any visit to the document page or to an `f1maimigp.com` host: treat the account as exposed and continue with H2 at once.
- Same invite structure with a different host: preserve the full `.eml`, extract the unfolded link and hunt for it tenant-wide.

**Hardening.**
- Add a calendar step to the phishing runbook. According to the source, Hard Delete in Microsoft Defender for Office 365 removes related calendar entries, but not events that a user added by hand from a calendar file.
- Review whether external invitations should be added to calendars automatically.

## Knowledge

An invitation is a second copy of the lure with its own alarm clock. Containment is complete when the link is gone from every place the user can click it, not when the email is gone.
