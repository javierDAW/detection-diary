# PEAK hunt H3 - SaaS bulk download or export after SSO takeover

> Limits: derived from Okta Threat Intelligence reporting on cluster O-UNC-053 as relayed by The Hacker News and Help Net Security (2026-11-24); reporting describes SaaS data theft after SSO account takeover and extortion through the INCEPTION data leak site; no SaaS application list, export tool, user agent or exfiltration endpoint was published; queries not run on real telemetry. Generic, low-confidence hunting logic.

## Prepare

**Hypothesis.** If O-UNC-053 took over an SSO account, then within hours of the first sign-in from a new device or network the same identity pulled an unusual volume of data from SaaS applications reachable through the SSO dashboard (file stores, CRM, ticketing), before the organisation appeared on the INCEPTION leak site.

**ATT&CK.** T1213 (Data from Information Repositories), T1567 (Exfiltration Over Web Service), T1657 (Financial Theft), T1078.004 (Valid Accounts: Cloud Accounts).

**Data sources.** Defender for Cloud Apps `CloudAppEvents` and Microsoft 365 unified audit (`sigma/04_okta_or_entra_bulk_download_or_export_after_new_session.yml`, `kql/k3_saas_bulk_download_within_2h_of_new_device_signin.kql`), Okta `user.authentication.sso` events (which apps the session opened), native SaaS audit logs (Salesforce Event Monitoring report export events, Google Workspace Drive audit, ticketing exports).

**Scope window.** 7 days; 30-day baseline per user for devices, networks and download volume.

## Execute

1. Run `kql/k3`. Tune `downloadThreshold` to the tenant baseline (start at 200 downloads per hour per user).
2. From the Okta System Log, list the applications the suspect session opened:

```bash
# Author: Jarmi
curl -s -H "Authorization: SSWS ${OKTA_API_TOKEN}" \
  "https://<your_org>.okta.com/api/v1/logs?filter=eventType+eq+%22user.authentication.sso%22+and+actor.alternateId+eq+%22<user@example.com>%22&limit=1000" |
  jq -r '.[] | [.published, .client.ipAddress, (.target[]? | select(.type=="AppInstance") | .displayName)] | @tsv'
```

3. For each application opened, pull that application's native export / bulk API / report download events for the same window and IP.
4. Compare the download IPs with the sign-in IP from H2; same new IP on both sides confirms the session.
5. Estimate the data set taken (record counts, file names) for legal and extortion response.

## Expected results

- Clean: bulk downloads from known devices, by compliance or migration accounts, with tickets.
- Compromised: a burst of downloads or report exports from a new IP within two hours of a vishing-assisted sign-in, across applications the user seldom uses.

## False positives

- Laptop refresh resyncs, eDiscovery and legal hold exports, SaaS migrations, backup tools running in user context.

## Action on match

- Revoke the session and tokens (see H2), block the source IP at the SaaS and IdP layer, and preserve audit logs before retention expires.
- Engage legal and incident response for data-breach notification assessment; expect an extortion contact or a leak site post.
- Do not negotiate or contact the leak site from corporate infrastructure; monitor the INCEPTION site via threat intelligence providers only.

## Knowledge

In SSO-takeover extortion there is no malware and no encryption: the entire impact is a few hours of legitimate-looking downloads. The detection anchor is the join between a new-device sign-in and an abnormal volume, not either signal alone.
