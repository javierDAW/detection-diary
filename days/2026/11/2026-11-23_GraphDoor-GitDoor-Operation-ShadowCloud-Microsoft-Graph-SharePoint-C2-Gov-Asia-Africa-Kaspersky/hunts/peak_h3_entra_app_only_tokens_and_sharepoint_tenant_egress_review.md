# PEAK hunt H3 - Entra app-only token requests and egress to the ShadowCloud SharePoint tenants

> Limits: derived from vendor-published artifacts (Kaspersky GReAT, Operation ShadowCloud, 2026-11-17); no sample analysed; queries not run on real telemetry.

## Prepare

**Hypothesis.** If GraphDoor runs on a host, the host requests an app-only token for an application registered in the attacker's tenant (`POST /8f50c589-a4d6-4df4-95bb-2fb7f5983fe5/oauth2/v2.0/token`, `grant_type=client_credentials`, scope `https://graph.microsoft.com/.default`) and then writes to SharePoint sites `buildersemp.sharepoint.com` or `cskautogo.sharepoint.com`.

**Important visibility limit.** The application, its client secret and the sign-in events live in the **attacker's** Entra tenant. The victim's own `SigninLogs`, `AADServicePrincipalSignInLogs` and `AuditLogs` will NOT record these token requests. The visible signal on the defender side is egress: DNS, proxy, firewall and endpoint network telemetry towards `login.microsoftonline.com` with a foreign tenant ID in the URL path and towards the two attacker SharePoint hosts. The own-tenant review below is a hygiene check to rule out a variant that abuses an app in the victim tenant; it is not expected to show this campaign.

**ATT&CK.** T1102.002 (Web Service: Bidirectional Communication), T1567.002 (Exfiltration to Cloud Storage), T1550.001 (Application Access Token), T1071.001 (Web Protocols).

**Data sources.** Web proxy logs with full URL (TLS inspection), DNS logs, `DeviceNetworkEvents` (`kql/k2_non_browser_processes_to_graph_sharepoint_github_ably.kql`), Sysmon EID 22 (`sigma/04_dns_or_connection_to_shadowcloud_sharepoint_tenants_or_meshagent_ip.yml`), `suricata/shadowcloud_graphdoor_gitdoor.rules` sid 9153002, and for the hygiene check Entra `AADServicePrincipalSignInLogs` and `AuditLogs`.

**Scope window.** 90 days for egress logs; 30 days for Entra.

## Execute

1. Egress to the attacker tenants (endpoint view):

```kql
// Author: Jarmi
DeviceNetworkEvents
| where Timestamp > ago(90d)
| where RemoteUrl has_any ("buildersemp.sharepoint.com", "cskautogo.sharepoint.com")
| summarize FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Hits = count()
    by DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath, RemoteUrl
```

2. Token requests to a foreign tenant ID. If the proxy logs the URL path, list every tenant GUID requested from `login.microsoftonline.com` and compare with your own tenant ID and approved partners. Example on an exported proxy log (CSV with a `url` column):

```bash
# Author: Jarmi
OWN_TENANT="<add_own_tenant_id>"
grep -Eio 'login\.microsoftonline\.com/[0-9a-f-]{36}/oauth2/v2\.0/token' proxy_export.csv \
  | awk -F/ '{print tolower($2)}' | sort | uniq -c | sort -rn | grep -v "$OWN_TENANT"
grep -i '8f50c589-a4d6-4df4-95bb-2fb7f5983fe5' proxy_export.csv
```

3. Correlate source hosts from steps 1 and 2 with the requesting process (`kql/k2`); a non-browser, non-Office process requesting tokens for a foreign tenant is the core finding.
4. Hygiene check in the own tenant (not expected to show this campaign): new or rarely used service principals using client credentials, and recently added credentials.

```kql
// Author: Jarmi
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(30d)
| where ResourceDisplayName in ("Microsoft Graph", "Office 365 SharePoint Online")
| summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), SignIns = count(), IPs = make_set(IPAddress, 20)
    by ServicePrincipalName, AppId, ResourceDisplayName
| order by FirstSeen desc
```

```kql
// Author: Jarmi
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName in ("Add service principal credentials", "Update application - Certificates and secrets management", "Add application", "Consent to application")
| project TimeGenerated, OperationName, InitiatedBy, TargetResources
```

## Expected results

- Clean: token requests only to the own tenant ID and approved partner tenants; no traffic to `buildersemp` or `cskautogo`.
- Compromised: an endpoint process requesting `client_credentials` tokens from tenant `8f50c589-a4d6-4df4-95bb-2fb7f5983fe5` (or another unknown tenant) followed by SharePoint PUT traffic to one of the two attacker sites.

## False positives

- Multi-tenant SaaS integrations and B2B guest access legitimately hit foreign tenant IDs; validate the tenant against the partner list and the requesting process.

## Action on match

- Isolate the host and capture memory; block the two SharePoint hosts and, if the proxy supports path rules, the attacker tenant token endpoint.
- Report the tenant ID and SharePoint sites to Microsoft for takedown; the attacker app credentials cannot be revoked from the victim side.
- Consider Microsoft Entra tenant restrictions (v2) to limit outbound authentication to approved tenants.

## Knowledge

Cross-tenant C2 inverts the usual identity hunt: there is nothing to find in your own sign-in logs because the attacker authenticates to their own tenant. Tenant restrictions and URL-path egress logging are what turn "Microsoft traffic" into an attributable signal.
