# PEAK hunt H1 - AWS-signed mail that was not addressed to the person who received it

> Limits: based on KnowBe4 (2026-12-16). Verified there: the authentication results, the SRS envelope domain, the onmicrosoft.com mailbox in the footer and the relay domains. Generic hunting logic: the queries, the script and the thresholds. The source text we use has no IP addresses, no Message-ID values and no exact subject. Queries not run on real telemetry.

## Prepare

**Hypothesis.** If a signed CloudWatch alert was replayed to our users, the message passes SPF, DKIM and DMARC, but two things do not fit: the envelope sender is not an AWS domain, and the footer names an onmicrosoft.com mailbox that is neither the recipient nor one of our own alarm subscribers.

**ATT&CK.** T1672, T1566.004, T1583.001.

**Data sources.** Defender XDR `EmailEvents`; mail gateway logs with envelope sender and DKIM domain; exported `.eml` files; our own AWS notification subscriptions. Content: `sigma/01`, `sigma/02`, `sigma/03`, `kql/k1`, `kql/k2`, `yara/aws_cloudwatch_dkim_replay_callback_phishing_2026.yar`.

**Scope window.** 2026-10-05 to 2026-11-20 is the published campaign. Defender advanced hunting keeps 30 days, so use a mail archive or Sentinel for that period. Then continue to today, because the method still works with new domains.

## Execute

**Method.**

1. Run `kql/k1` for the published domains and number.
2. List AWS mail by envelope domain. Rare domains are the lead.

```kql
// Author: Jarmi
EmailEvents
| where Timestamp > ago(30d) and EmailDirection == "Inbound"
| where SenderFromDomain =~ "aws.com" or SenderFromDomain endswith ".aws.com"
| extend Auth = todynamic(AuthenticationDetails)
| where tostring(Auth.DMARC) =~ "pass"
| where not(SenderMailFromDomain matches regex @"(?i)(^|\.)(aws\.com|amazonses\.com|amazonaws\.com|amazon\.com)$")
| summarize Messages = dcount(NetworkMessageId), Recipients = dcount(RecipientEmailAddress), FirstSeen = min(Timestamp),
            LastSeen = max(Timestamp), Subjects = make_set(Subject, 5) by SenderMailFromDomain
| order by Recipients desc
```

3. Export a few messages for each unknown envelope domain and read headers and footer. The script prints the facts to compare. It does not decide.

```python
# Author: Jarmi
import re, sys
from email import policy
from email.parser import BytesParser

with open(sys.argv[1], "rb") as handle:
    msg = BytesParser(policy=policy.default).parse(handle)
print("From:       ", msg["From"])
print("To:         ", msg["To"])
print("Return-Path:", msg["Return-Path"])
for sig in msg.get_all("DKIM-Signature", []):
    tags = dict(re.findall(r"\b(d|t|x)=([^;\s]+)", str(sig)))
    print("DKIM d=", tags.get("d"), "signed t=", tags.get("t"), "expiry x=", tags.get("x"))
text = ""
for part in msg.walk():
    if part.get_content_maintype() == "text":
        text += part.get_content()
print("Mailboxes in body:", sorted(set(re.findall(r"[\w.+-]+@[\w-]+\.onmicrosoft\.com", text, re.I))))
```

4. Compare the body mailbox with the delivery recipient, your own tenant name and the subscription list of your AWS accounts.

```bash
# Author: Jarmi
# Run per account and region. This lists our own subscribers only, not the attacker's.
aws sns list-subscriptions --query "Subscriptions[?Protocol=='email'].Endpoint" --output text
```

## Act

**Expected result.** Most organizations should see a small set of envelope domains that belong to known forwarders. A replay adds a new domain that sends the same alert to several people who never subscribed to an alarm.

**Expected benign (false positives).** Colleagues, partners and managed service providers who forward real alerts; ticket systems and shared mailboxes; our own tenant's onmicrosoft.com addresses.

**Action on match.**
- Published domain, or unknown mailbox in the footer plus payment text: remove the message from all mailboxes, block the envelope domain, and ask each recipient whether they called. If yes, go to H3 at once.
- Unknown forwarder with a normal alert: find the owner and add the domain to the baseline.
- Keep the full `.eml` with headers. Report abuse to AWS and Microsoft, because both platforms were used.

**Hardening.** Do not block aws.com or amazonses.com as a whole: real alerts use the same signature. Score the mismatch between From and envelope domain instead, and limit any allow rule for AWS mail that skips content checks.

## Knowledge

DKIM proves that AWS signed the content. It does not prove that AWS sent it to you, or that the text is true. Ask who the message was written for, not only who signed it.
