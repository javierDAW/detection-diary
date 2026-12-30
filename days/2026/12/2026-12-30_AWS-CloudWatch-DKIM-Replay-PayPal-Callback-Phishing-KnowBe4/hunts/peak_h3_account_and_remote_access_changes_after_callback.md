# PEAK hunt H3 - What changed in the 24 hours after a user got the callback mail

> Limits: based on KnowBe4 (2026-12-16). Verified there: after the call, a person or an AI voice agent may ask for credentials and MFA codes, run payment fraud or have the victim install remote access tools. The source names no tool and no host or account artifact. Everything else here is generic hunting logic with low confidence, including the 24 hour window. Queries not run on real telemetry.

## Prepare

**Hypothesis.** If a user called the number, we will see at least one of these within 24 hours of the mail: a call to our help desk about the charge, a new MFA method, a sign-in from an unusual place, or the first start of a remote access tool on their device.

**ATT&CK.** T1566.004, T1219, T1621, T1556.006.

**Data sources.** Defender XDR `EmailEvents`, `DeviceProcessEvents`, `IdentityLogonEvents`; Entra `AuditLogs` and `SigninLogs` in Sentinel; help desk tickets; finance team reports. Content: `kql/k2`, `kql/k3`.

**Scope window.** 24 hours after each delivery found in H1 or H2.

## Execute

**Method.**

1. Build the list of recipients and delivery times from `kql/k1` and `kql/k2`. Without confirmed lure mail this hunt is mostly noise.
2. Ask the users first. A short, friendly question ("Did you call the number?") is faster and more reliable than any query here.
3. Look for new MFA methods after delivery.

```kql
// Author: Jarmi
// Needs EmailEvents and AuditLogs in the same workspace (Sentinel or the unified portal).
let recipients = dynamic(["<add_recipient_upns_from_h1_h2>"]);
let mail = EmailEvents
    | where TimeGenerated > ago(30d) and RecipientEmailAddress in~ (recipients)
    | where NetworkMessageId in ("<add_confirmed_message_ids>")
    | project MailTime = TimeGenerated, Upn = tolower(RecipientEmailAddress);
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName in ("User registered security info", "User changed default security info", "User deleted security info")
| extend Upn = tolower(tostring(TargetResources[0].userPrincipalName))
| join kind=inner mail on Upn
| where TimeGenerated between (MailTime .. (MailTime + 24h))
| project MailTime, TimeGenerated, Upn, OperationName, ResultReason, InitiatedBy
```

4. Fill the placeholder in `kql/k3` with your list of remote access tools, set `window` to `24h`, and run it. Start with tools your company does not approve.
5. Check whether the tool is new for that device. A tool that was there before the mail is a weak lead.

```kql
// Author: Jarmi
let devices = dynamic(["<add_device_names>"]);
DeviceProcessEvents
| where Timestamp > ago(30d) and DeviceName in~ (devices)
| where FileName in~ ("<add_known_rmm_process_names>")
| summarize FirstStart = min(Timestamp), Starts = count(), Paths = make_set(FolderPath, 5) by DeviceName, FileName, AccountUpn
| order by FirstStart asc
```

6. Search help desk tickets for "PayPal", "Amazon", "charge" and "refund" in the same window. Ask finance about unusual payments or gift card purchases by these users.

## Act

**Expected result.** For most recipients: nothing. One new MFA method or one new remote tool close to the delivery time is enough for a conversation with the user.

**Expected benign (false positives).** Phone replacement and onboarding, planned help desk sessions, software rollouts, and users who report the mail without having called.

**Action on match.**
- User confirms the call and shared a password or code: revoke sessions, reset the password, remove unknown MFA methods, and review sign-ins since the call.
- User installed a remote tool: isolate the device, keep the installer and the tool logs, then rebuild or clean it. Change passwords from a different device.
- Payment made: call the bank through its official number at once and keep the evidence.
- Time match without confirmation: keep it as low confidence and close it when the user or the help desk explains it.

**Blind spots.** Calls from a private phone, private devices and personal PayPal accounts leave no trace in company logs. No finding is not proof that nobody called.

## Knowledge

In callback phishing the attack moves from a logged channel to an unlogged one. The best sensor for that gap is a user who is not afraid to say "I called".
