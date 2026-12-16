# PEAK hunt H3 - one datacenter IP completing MFA into My Sign-Ins for several identities, plus "." inbox rules

> Limits: derived from Huntress "Hostile Harbor phishing kit" (2026-12-14), corroborated by BleepingComputer (2026-12-15) and Cyber Security News. The multi-identity pointer is Huntress's own hunting suggestion; the inbox-rule names (".", "..", "...") and the post-compromise actions (mailbox access, SharePoint, M365 admin) are published. Socket.IO event names and kit user agents are not published, so no network or UA fingerprint is used. Published IPs are aged and will decay (159.198.75.197 quiet since Nov 14; password relays quiet since Nov 23). Queries not run on a real tenant.

## Prepare

**Hypothesis.** If the kit's takeover host is working through several identities of the tenant, then a single non-corporate IP will complete MFA into My Sign-Ins and Account Controls V2 for two or more users on the same day, and the same IP (or session) will create inbox rules named ".", ".." or "..." that hide mail from specific domains.

**ATT&CK.** T1078.004 (Cloud Accounts), T1098.005 (Device Registration), T1564.008 (Email Hiding Rules), T1114.002 (Remote Email Collection), T1213.002 (SharePoint), T1534 (Internal Spearphishing).

**Data sources.** `SigninLogs`, `OfficeActivity` (Exchange `New-InboxRule`, `Set-InboxRule`, `UpdateInboxRules`, `MailItemsAccessed`), `CloudAppEvents`, SharePoint and directory audit. Detection content: `../kql/k3_one_ip_security_info_multi_identity_and_dot_inbox_rules.kql`, `../sigma/03_m365_inbox_rule_punctuation_only_name.yml`.

**Scope window.** 2026-09-01 to today; one-day bins for the multi-identity count.

## Execute

1. Run `kql/k3` over 14 days, after filling `<add_known_egress_ips>` with corporate NAT and VPN egress.
2. For every IP that served two or more identities, list what else it did:

```kql
// Author: Jarmi
let suspectIp = "<suspect_ip>";
union isfuzzy=true
  (SigninLogs | where IPAddress == suspectIp | project TimeGenerated, Source = "SignIn", User = UserPrincipalName, Detail = AppDisplayName),
  (AuditLogs | where tostring(InitiatedBy.user.ipAddress) == suspectIp | project TimeGenerated, Source = "Audit", User = tostring(InitiatedBy.user.userPrincipalName), Detail = OperationName),
  (OfficeActivity | where ClientIP has suspectIp | project TimeGenerated, Source = strcat("UAL-", OfficeWorkload), User = UserId, Detail = Operation)
| order by TimeGenerated asc
```

3. Inspect every punctuation-only rule: which sender domains it moves or deletes (the hidden domains usually reveal the fraud the operator is running, for example replies from a vendor being impersonated).
4. Check outbound mail from the affected mailboxes for internal or partner phishing (T1534) and SharePoint downloads (T1213.002).

## Expected results

- Benign: corporate egress or VPN IPs serving many users during an MFA enrollment drive; inbox rules with descriptive names.
- Suspicious: a hosting-provider IP (published examples: `2a02:4780:75:359a::1`, `159.198.75.197`, `128.254.195.93`) completing MFA into My Sign-Ins / Account Controls V2 for several users; rules named `.`, `..`, `...`; mail from a specific external domain moved to Deleted Items or RSS Feeds.

## False positives

- Shared cloud egress (Zscaler, Netskope, other SSE) that is not yet in the allowlist.
- Helpdesk staff registering MFA on behalf of users from a jump host (rare; verify the change ticket).

## Action on match

- Contain every identity seen on that IP, not only the one that triggered the alert.
- Remove the hiding rules after exporting them as evidence (`Get-InboxRule -Mailbox <upn> | Format-List *`).
- Block the IP at Conditional Access (named location) and notify partners whose domains were hidden; they are the likely next BEC targets.

## Knowledge

A takeover infrastructure that serves many victims leaks a cross-identity pattern: the same IP doing the same rare action (MFA enrollment, punctuation-named rules) for unrelated users. Aggregating by IP and day turns per-user noise into a campaign signal.
