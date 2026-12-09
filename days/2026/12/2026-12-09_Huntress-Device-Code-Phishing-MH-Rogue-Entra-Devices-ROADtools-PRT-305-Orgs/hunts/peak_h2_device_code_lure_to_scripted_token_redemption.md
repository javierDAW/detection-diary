# PEAK hunt H2 - device code lure followed by scripted token redemption from datacenter IPs

> Limits: derived from Huntress "Device code phishing and M365 registrations" (2026-12-03) and BleepingComputer / Help Net Security / The Register coverage (2026-12-03/04). Huntress publishes the lure theme (Adobe-protected NDA with Microsoft and Adobe branding), the AADSTS50199 + Microsoft Authentication Broker signal, the residential proxy providers, five redemption IPs and the scripting user agents. It does NOT publish lure sender addresses, lure domains or client IDs other than the Authentication Broker. Residential exits are not listed because Huntress saw none reused against more than two victims. Queries not run on a real tenant.

## Prepare

**Hypothesis.** If a user entered an attacker-generated code on the legitimate Microsoft device login page, then the sign-in logs show a device-code / Microsoft Authentication Broker sign-in (often first as ResultType 50199, CMSI interrupt) from a residential broadband IP, followed within minutes to hours by sign-ins for the same user from a different, datacenter IP with a scripting user agent (`python-requests/2.32.5`, `python-requests/2.34.2`, `python-httpx`, `node`, `node-fetch`, `undici`, `axios`) or the registration agent `Dsreg/10.0 (Windows ...)`.

**ATT&CK.** T1566.002 (Phishing: Spearphishing Link), T1528 (Steal Application Access Token), T1078.004 (Valid Accounts: Cloud Accounts), T1090.003 (Proxy: Multi-hop Proxy).

**Data sources.** Sentinel `SigninLogs` and `AADNonInteractiveUserSignInLogs` (both are needed: redemption often lands in the non-interactive table); `EmailEvents` / `UrlClickEvents` for the lure if Defender for Office is present; Defender XDR alert "User session compromised by device code phishing (attack disruption)". Detection content: `../kql/k2_device_code_auth_broker_then_scripted_redemption.kql`, `../sigma/03_entra_signin_device_code_auth_broker_scripted_client.yml`, `../suricata/device_code_phishing_roadtools_redemption_infra.rules` (sids 902720001-902720002, aged IPs).

**Scope window.** 2026-11-01 to today; activity was mostly on weekdays. Re-run weekly while the campaign is reported active.

## Execute

1. Run `kql/k2` over 14 days, then widen to 30. Priority: rows with `AnyKnownCampaignIp == 1` (181.214.147.42, 92.62.251.249, 37.252.11.196, 146.103.38.149, 193.109.193.166) and `Successes > 0`.
2. Behavioural pass without the IP list (the IPs decay): keep pairs where the lure IP is residential broadband and the redemption IP belongs to a hosting ASN. Enrich `RedeemIps` with your ASN / hosting-provider feed.
3. Count device-code usage baseline for the tenant; if nobody legitimately uses it, every hit in step 1 is suspicious:

```kql
// Author: Jarmi
union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(30d)
| where AuthenticationProtocol =~ "deviceCode"
| summarize Users = dcount(UserPrincipalName), Apps = make_set(AppDisplayName, 20), UAs = make_set(UserAgent, 20) by bin(TimeGenerated, 1d)
| order by TimeGenerated desc
```

4. Find the lure: search mail for the NDA / Adobe theme around the lure time (`EmailEvents` where `Subject has_any ("NDA", "Adobe")` and the recipient matches). Huntress does not publish sender or URL, so pivot from the victim mailbox, not from IOCs.
5. For each confirmed pair, run H1 (was a device registered?) and H3 (what did the PRT reach?).

## Expected results

- Benign: device code sign-ins from known conference-room devices or approved CLI tools, same IP and UA throughout.
- Suspicious: 50199 for Microsoft Authentication Broker from a US/UK broadband IP, then python-requests from a Polish or other datacenter IP within the same hour; multiple failed then successful scripted sign-ins (Huntress counted 1,186 failed vs 197 successful across 337 orgs).

## False positives

- Developers using Azure CLI / PowerShell device login from a jump host.
- Users travelling or on mobile hotspots (IP change without UA change: not a match).

## Action on match

- Revoke sessions, reset credentials, and delete any device registered after the lure (H1).
- Block the device code flow with a Conditional Access authentication-flows policy, with a scoped exception only for documented use.
- Hunt the remaining recipients of the same lure message.

## Knowledge

Device code phishing never touches a fake login page, so URL reputation and credential-harvest detections stay silent. The seam is the hand-off: the human approves from one network and a script redeems from another. Correlate the approval and the redemption per user instead of looking at either sign-in alone.
