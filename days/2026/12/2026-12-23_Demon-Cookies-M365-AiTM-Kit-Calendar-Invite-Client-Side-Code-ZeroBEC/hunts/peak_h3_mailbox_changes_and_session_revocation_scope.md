# PEAK hunt H3 - Mailbox changes after a stolen session, and proof that access was really cut

> Limits: low confidence for this kit. ZeroBEC (2026-12-22) recommends reviewing mail access, inbox rules, forwarding and unexpected replies, but we have no published rule name, folder, recipient or fraud message. The hunt looks for general behavior after an AiTM compromise. Queries not run on real telemetry.

## Prepare

**Hypothesis.** If an operator used a stolen Microsoft 365 session, the mailbox shows reading, new rules, forwarding or replies that the owner did not make, and activity may continue after a password reset if the sessions were not revoked.

**ATT&CK.** T1114.002, T1114.003, T1564.008, T1534, T1550.004.

**Data sources.** Sentinel `OfficeActivity`, `AuditLogs`, `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `MicrosoftGraphActivityLogs`; Defender XDR `CloudAppEvents`; Exchange Online PowerShell. Content: `sigma/04`, `kql/k3`.

**Scope window.** From the first suspect sign-in found in H2 to at least seven days after containment.

## Execute

**Method.**

1. Run `kql/k3` for accounts with a sign-in from a published address. For accounts found another way, use this version:

```kql
// Author: Jarmi
OfficeActivity
| where TimeGenerated between (datetime("<add_first_suspect_signin_utc>") .. now())
| where UserId =~ "<add_user_upn>"
| where Operation in~ ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox", "Send", "SendAs", "HardDelete", "SoftDelete")
| project TimeGenerated, Operation, ClientIP, Parameters
| order by TimeGenerated asc
```

2. Read the current state directly. Audit records show changes; this shows what is still active, including hidden rules.

```powershell
# Author: Jarmi
$u = '<add_user_upn>'
Get-InboxRule -Mailbox $u -IncludeHidden | Select-Object Name, Enabled, From, SubjectContainsWords, MoveToFolder, DeleteMessage, ForwardTo, RedirectTo
Get-Mailbox -Identity $u | Select-Object ForwardingSmtpAddress, ForwardingAddress, DeliverToMailboxAndForward
Get-MailboxPermission -Identity $u | Where-Object { -not $_.IsInherited -and $_.User -notlike 'NT AUTHORITY*' }
```

3. Compare sent items with the owner. Focus on replies in payment, invoice and bank-detail threads, and on messages missing from Sent Items.
4. Revoke sessions, then check that nothing continues.

```powershell
# Author: Jarmi
Revoke-MgUserSignInSession -UserId '<add_user_upn>'
```

```kql
// Author: Jarmi
let user = "<add_user_upn>";
let revokedAt = datetime("<add_revocation_time_utc>");
union
    (SigninLogs | where TimeGenerated > revokedAt | where UserPrincipalName =~ user
        | project TimeGenerated, LogSource = "interactive", IPAddress, AppDisplayName, ResultType, UniqueTokenIdentifier),
    (AADNonInteractiveUserSignInLogs | where TimeGenerated > revokedAt | where UserPrincipalName =~ user
        | project TimeGenerated, LogSource = "non-interactive", IPAddress, AppDisplayName, ResultType, UniqueTokenIdentifier)
| order by TimeGenerated asc
```

5. Look for persistence outside the mailbox: new authentication methods, new devices and new application consent in `AuditLogs`, from the first suspect sign-in onward. These are general AiTM checks; the source does not report them for this kit.

```kql
// Author: Jarmi
AuditLogs
| where TimeGenerated > datetime("<add_first_suspect_signin_utc>")
| where OperationName has_any ("security info", "Consent to application", "Register device", "Add registered owner to device")
| where tostring(InitiatedBy) has "<add_user_upn>" or tostring(TargetResources) has "<add_user_upn>"
| project TimeGenerated, OperationName, Result, InitiatedBy, TargetResources
```

## Act

**Expected benign.** Personal sorting rules, assistants with delegated access, helpdesk or migration forwarding, and the user's own new phone after the reset. Ask the user by phone, not by email, while the mailbox may still be watched.

**Escalation.**
- Rule or forwarding that the owner does not recognise: export it as evidence, then remove it, and review all mail it touched.
- Any reply about payments that the owner did not write: contact finance and the counterparty by a known phone number immediately, and ask the bank to recall any transfer.
- Activity from a foreign address after revocation: access tokens already issued can stay valid for a limited time. If it goes on beyond that, block the account and look for a second method of access.

**Hardening.**
- Block automatic external forwarding in the outbound spam policy, with named exceptions.
- Make session revocation, authentication-method review and rule review one fixed runbook step after every AiTM case.
- Consider continuous access evaluation and token protection where your licences and clients support them.

## Knowledge

A password reset changes what the attacker knows, not what the attacker holds. Recovery is proven by silence in the non-interactive sign-in log after revocation, not by the reset itself.
