# PEAK hunt H3 - Phone Link locker and MFA interception (studiogalaktika RMM malware)

> Limits: Cyderes (2026-12-09) describes PhoneLinkSyncNotice.exe behaviour (fake Phone Link error, DisableTaskMgr, 800 ms Taskmgr kill loop, blocked hotkeys, real Phone Link window kept on top). Whether a given authenticator prompt can be approved through Phone Link depends on the app and phone; this hunt looks for the conditions, not proof of approval. Not run on real data.

## Prepare

**Hypothesis.** On an infected PC paired with the user's phone, the operator ran the locker while reading SMS codes or mirrored prompts through Phone Link, and the identity logs show MFA completions or new MFA methods during that window.

**ATT&CK.** T1111 (Multi-Factor Authentication Interception), T1112 (Modify Registry), T1219 (Remote Access Tools).

**Data sources.** `../sigma/04_disabletaskmgr_set_by_user_process.yml`, `../kql/k1_*` (DisableTaskMgr branch), process events for `PhoneExperienceHost.exe` (Phone Link) and the locker, Entra ID `SigninLogs` and `AuditLogs`, helpdesk tickets mentioning a Phone Link error.

**Baseline.** Users who legitimately use Phone Link on corporate PCs (many estates block it by policy).

## Execute

1. Find `DisableTaskMgr = 1` written by a user process, and `PhoneLinkSyncNotice` in Run keys or process names.
2. For each host, list `PhoneExperienceHost.exe` activity and the logged-on user.
3. In Entra ID, pull that user's sign-ins and MFA events for the infection window:

```kql
// Author: Jarmi
SigninLogs
| where TimeGenerated > ago(30d)
| where UserPrincipalName == "<add_user_upn>"
| where AuthenticationRequirement == "multiFactorAuthentication"
| project TimeGenerated, AppDisplayName, IPAddress, Location, ResultType,
          MfaMethod = tostring(parse_json(AuthenticationDetails)[1].authenticationMethod)
| order by TimeGenerated asc
```

4. In `AuditLogs`, check for new authentication methods registered or password resets via SMS in the same window.

## Act with Knowledge

**Expected benign results.** Kiosk lockdown tools setting DisableTaskMgr; normal MFA from the user's own location.

**Escalation criteria.** Locker activity on a host plus MFA completions from unfamiliar IPs, new MFA methods, or SMS-based resets in the same hours. Revoke sessions, remove the new methods, unpair Phone Link, and move the user to phishing-resistant MFA.

**Output.** Affected identities, a policy decision on Phone Link for corporate PCs, and a request to move high-risk users off SMS and push-only factors.
