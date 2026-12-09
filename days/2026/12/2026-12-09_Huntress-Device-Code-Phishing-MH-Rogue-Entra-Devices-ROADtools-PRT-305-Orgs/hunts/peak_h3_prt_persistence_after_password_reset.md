# PEAK hunt H3 - PRT persistence through a rogue device after password reset (data access and mailbox changes)

> Limits: derived from Huntress "Device code phishing and M365 registrations" (2026-12-03) and BleepingComputer / Help Net Security / The Register coverage. Huntress states that the registered device yields a Primary Refresh Token, that "a password reset alone doesn't remove the access; the device has to be deleted", that the token can satisfy Conditional Access requiring a registered device, and that the goal is data theft across Office, OneDrive, SharePoint and Exchange. It recommends auditing MFA methods and inbox rules but does not publish specific inbox rule names, exfiltrated file paths or volumes. The mailbox and file branches below are generic clues. Queries not run on a real tenant.

## Prepare

**Hypothesis.** If an account had a rogue device registered (H1), then after the registration - and after any password reset - the account keeps producing non-interactive sign-ins whose user agent switches from a standard browser/OS string to `python-requests`, `node` or similar, from IPs the user never used, followed by mailbox rule changes, new MFA methods or bulk access to Exchange, OneDrive and SharePoint.

**ATT&CK.** T1098.005 (Account Manipulation: Device Registration), T1550.001 (Use Alternate Authentication Material: Application Access Token), T1078.004 (Valid Accounts: Cloud Accounts), T1564.008 (Hide Artifacts: Email Hiding Rules).

**Data sources.** Sentinel `AuditLogs` (device registration, `User registered security info`, password reset events), `AADNonInteractiveUserSignInLogs`, `OfficeActivity` (Exchange `New-InboxRule` / `Set-InboxRule` / `UpdateInboxRules`, SharePoint / OneDrive `FileDownloaded`, `FileAccessed`), Defender XDR alerts "Possible use of a stolen session cookie", "Email messages removed after delivery", "Azure AD threat intelligence". Detection content: `../kql/k3_post_registration_ua_switch_and_inbox_rules.kql`.

**Scope window.** From each rogue device's registration time to now; the PRT stays valid while the device object exists.

## Execute

1. Run `kql/k3` for 30 days. Rows with `ScriptAfterReg == true` are the strongest signal; `RuleAfterReg` adds context.
2. Check whether access continued after a password reset (the core lesson of this case):

```kql
// Author: Jarmi
let resets = AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName in ("Reset password (by admin)", "Reset user password", "Change user password", "Reset password (self-service)")
| extend UserPrincipalName = tolower(tostring(TargetResources[0].userPrincipalName))
| summarize LastReset = max(TimeGenerated) by UserPrincipalName;
AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(30d) and ResultType == "0"
| extend UserPrincipalName = tolower(UserPrincipalName), DeviceName = tostring(DeviceDetail.displayName)
| join kind=inner resets on UserPrincipalName
| where TimeGenerated > LastReset
| summarize AfterReset = count(), Devices = make_set(DeviceName, 10), UAs = make_set(UserAgent, 10), Ips = make_set(IPAddress, 20),
            Resources = make_set(ResourceDisplayName, 20) by UserPrincipalName, LastReset
| where Devices has_any ("MH-", "DESKTOP-", "Device-", "GraphSpy") or UAs has_any ("python-requests", "node", "undici", "axios", "httpx")
```

3. Review MFA method changes after the registration time (`AuditLogs | where OperationName has "security info"`).
4. Review Exchange and file access from the redemption IPs or scripting UAs: inbox rules that move or delete mail, mail items accessed in bulk, OneDrive / SharePoint downloads. Correlate with the Defender alert "Email messages removed after delivery".
5. Confirm in the device inventory that the rogue device object still exists; if it does, the foothold is live regardless of any password reset.

## Expected results

- Benign: non-interactive sign-ins from the user's managed devices with consistent UA after a reset.
- Suspicious: successful non-interactive sign-ins after the reset, attributed to an MH- / DESKTOP- / Device- device or a scripting UA; new inbox rules or MFA methods in the days after the registration.

## False positives

- Users re-enrolling a laptop after a reset (device name matches the corporate standard, Intune enrollment present).
- Mail-client sync tools with node-based user agents; check the application ID.

## Action on match

- Delete the rogue device object first, then revoke sessions and reset credentials (order matters: reset without delete leaves the PRT usable).
- Remove attacker inbox rules and MFA methods; scope data exposure from `OfficeActivity` for the access window.
- Require MFA for device registration and cap devices per user so the next registration is blocked or challenged.

## Knowledge

Password reset is a credential control, not a session or device control. A Primary Refresh Token is bound to a device object; as long as that object exists in the directory, the attacker holds a key that the reset never touched. Remediation checklists for identity incidents must start from "which devices and tokens exist", not "which password was stolen".
