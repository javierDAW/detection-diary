# PEAK hunt H2 - Payload-free mail whose only call to action is a phone number

> Limits: based on KnowBe4 (2026-12-16). Verified there: no links and no attachments in the lure, 31 lure variants, 25 callback numbers, 72 percent of the numbers used for 1 to 2 days, and the number 1-810-627-8360 used by both tenants. Generic hunting logic: the phone pattern, the grouping and the thresholds. Only one number is known here. Queries not run on real telemetry.

## Prepare

**Hypothesis.** If callback phishing reaches our users through a trusted sender, mail logs will hold messages without attachments or outside links whose subject or body has a phone number and payment text, and the same number will appear for a very short time at several recipients.

**ATT&CK.** T1566.004, T1672.

**Data sources.** Defender XDR `EmailEvents` and `EmailUrlInfo`; mail archive or gateway with body search; user phishing reports; phone system call records if policy allows. Content: `sigma/02`, `sigma/04`, `kql/k1`, `kql/k2`, `yara/aws_cloudwatch_dkim_replay_callback_phishing_2026.yar`, `suricata/aws_cloudwatch_dkim_replay_relay_domains_2026.rules`.

**Scope window.** Published campaign 2026-10-05 to 2026-11-20, then a rolling 30 days.

## Execute

**Method.**

1. Run `kql/k2` and read every message with a score of 2 or more.
2. Pull phone numbers out of subjects, for all external senders, and look at how long each one lives.

```kql
// Author: Jarmi
let phonePattern = @"(?:^|[^\d])((?:\+?1[\s.\-]?)?\(?[2-9]\d{2}\)?[\s.\-]\d{3}[\s.\-]\d{4})(?:[^\d]|$)";
EmailEvents
| where Timestamp > ago(30d) and EmailDirection == "Inbound" and AttachmentCount == 0
| extend RawNumber = extract(phonePattern, 1, Subject)
| where isnotempty(RawNumber)
| extend Digits = replace_regex(RawNumber, @"\D", "")
| extend Number = iff(strlen(Digits) == 11 and Digits startswith "1", substring(Digits, 1), Digits)
| summarize Messages = dcount(NetworkMessageId), Recipients = dcount(RecipientEmailAddress), FirstSeen = min(Timestamp),
            LastSeen = max(Timestamp), Senders = make_set(SenderFromDomain, 10), Subjects = make_set(Subject, 5) by Number
| extend DaysActive = datetime_diff("day", LastSeen, FirstSeen) + 1
| where DaysActive <= 2 and Recipients >= 3
| order by Recipients desc
```

3. Repeat the search on message bodies in the mail archive. This step matters most, because `EmailEvents` has no body. Search for the published number, then for "PayPal" together with "do not recognize this purchase" in AWS mail.
4. Normalize numbers to digits before you compare them. The same number can be written in several ways.
5. Group results by lure text without the amount and the number. The amount changes per target, so exact text matching splits one campaign into many small ones.
6. If you have call records and a legal basis, check whether anyone in the company called a number from step 2 or 3.

## Act

**Expected result.** Long-lived numbers belong to suppliers and signatures. A campaign number is new, short-lived, seen by several recipients, and does not match the company named in the text.

**Expected benign (false positives).** Delivery notices, event reminders, recruiters and conference invites with a phone number in the subject. Short-lived numbers alone are not suspicious.

**Action on match.**
- Published number, or AWS sender plus payment text plus a phone number: remove the message tenant-wide and warn all recipients the same day.
- Outgoing call to such a number: treat the user as contacted by the attacker and start H3.
- New number: share it with your mail and phone teams, but do not rely on the block. Most numbers in this campaign were gone after 1 to 2 days.

**Hardening.** Teach one rule: never call a number from an unexpected payment message, look it up in the app or on the official site. Give users a report button that also accepts mail without a link.

## Knowledge

URL and attachment scanning have nothing to inspect here. The phone number is the payload, and it changes faster than a blocklist. Detect the shape of the message, and use the number to find the other recipients.
