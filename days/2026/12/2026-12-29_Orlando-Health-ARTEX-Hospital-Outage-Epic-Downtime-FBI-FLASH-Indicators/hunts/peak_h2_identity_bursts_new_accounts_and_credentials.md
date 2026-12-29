# PEAK hunt H2 - Identity bursts: new accounts, role changes and application credentials

> Limits: derived from the FBI FLASH-20261113-001 (2026-11-13) and PSA I-120526 (2026-12-05), which describe intrusions at other victims. Orlando Health has published no technical details, so nothing here describes what happened there. The hunt finds automated identity abuse in general; it cannot tell ARTEX from another tool or from a script of your own team. Thresholds are assumptions. Queries were not run on real telemetry.

## Prepare

**Hypothesis.** An automated operator holds a privileged identity and works faster than a person. The audit log then shows several new accounts, role assignments or service principal credentials from the same initiator within seconds or a few minutes, sometimes after a password spray. On premises, one account requests many service tickets in a short time.

**ATT&CK.** T1078.004 (Cloud Accounts), T1098.001 (Additional Cloud Credentials), T1098.003 (Additional Cloud Roles), T1136.003 (Create Account: Cloud Account), T1110.003 (Password Spraying), T1558.003 (Kerberoasting).

**Data sources.**
- Sentinel `AuditLogs` and `SigninLogs` (`kql/k3_identity_bursts_accounts_credentials_and_spray.kql`).
- Sentinel `SecurityEvent` from domain controllers: 4720 (account created), 4728 (member added to global group), 4769 (service ticket request).
- HR and change records, to explain planned batches.

**Scope window.** The last 30 days. The FBI says that some intrusions reached privileged access in under three hours, so review leads in windows of hours, not days.

## Execute

**Method.**
1. Run the three queries of `kql/k3` one at a time. Query C rows with `SuccessAfterStart = true` go first.
2. Search for role assignment bursts, which `kql/k3` does not cover:

```kql
// Author: Jarmi
// Low to medium confidence: three or more role assignments by one initiator in ten minutes
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName has "Add member to role" and Result =~ "success"
| extend Initiator = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName), "unknown")
| extend Target = coalesce(tostring(TargetResources[0].userPrincipalName), tostring(TargetResources[0].displayName))
| summarize Assignments = count(), Targets = make_set(Target, 20), Operations = make_set(OperationName, 5), First = min(TimeGenerated), Last = max(TimeGenerated)
    by Initiator, WindowStart = bin(TimeGenerated, 10m)
| where Assignments >= 3
| order by Assignments desc
```

3. Search the domain controllers for the same pattern:

```kql
// Author: Jarmi
// Low to medium confidence: account creation and group changes by one account in ten minutes
SecurityEvent
| where TimeGenerated > ago(30d) and EventID in (4720, 4728)
| summarize Created = countif(EventID == 4720), GroupAdds = countif(EventID == 4728), Targets = make_set(TargetAccount, 30), First = min(TimeGenerated), Last = max(TimeGenerated)
    by SubjectAccount, Computer, WindowStart = bin(TimeGenerated, 10m)
| where Created >= 5 or (Created >= 1 and GroupAdds >= 1)
| order by Created desc
```

4. Search for service ticket bursts with RC4 encryption:

```kql
// Author: Jarmi
// Low confidence where RC4 is still common. An agent that asks for AES tickets is missed
SecurityEvent
| where TimeGenerated > ago(7d) and EventID == 4769
| extend Encryption = extract(@'Name="TicketEncryptionType">([^<]+)<', 1, EventData),
         Service = extract(@'Name="ServiceName">([^<]+)<', 1, EventData),
         Requester = extract(@'Name="TargetUserName">([^<]+)<', 1, EventData),
         SourceIp = extract(@'Name="IpAddress">([^<]+)<', 1, EventData)
| where Encryption =~ "0x17" and Service !endswith "$" and Service !~ "krbtgt"
| summarize Services = dcount(Service), ServiceSample = make_set(Service, 20), First = min(TimeGenerated), Last = max(TimeGenerated)
    by Requester, SourceIp, WindowStart = bin(TimeGenerated, 5m)
| where Services >= 10
| order by Services desc
```

5. For each lead, build one timeline per initiator: first sign-in, source address, device, then every change. Gaps of one or two seconds between different kinds of change point to automation.
6. Ask the owner of the initiating account through a second channel. Match the batch with a change record.

## Act

**Expected benign.**
- HR provisioning, Entra Connect or other synchronization, and bulk guest invites.
- Onboarding of rotating staff and students, which in hospitals comes in large batches.
- Secret rotation pipelines and infrastructure-as-code runs that add application credentials.
- Many users with wrong passwords behind one VPN or site address, for example after a forced password reset.
- Service accounts of older applications that still need RC4 tickets.

**Escalation.**
- Escalate at once if the initiator has no change record and signed in from a new address or device.
- Escalate if a spray source later signs in with success, or if a new credential on an application is used within the hour.
- Revoke sessions and tokens of the initiator, disable the new accounts, and remove the new application credentials. Export the audit logs before cleaning up.
- List every credential that the initiator could read and rotate those too.
- If the first access came through a web application, continue with H1 on that application.

## Knowledge

A burst shows automation, not intent. The value of this hunt is the baseline: when you know which accounts create users or credentials in batches, a new initiator stands out by itself. A credential on a service principal survives a password reset of the person who added it, so always check applications after an account compromise.
