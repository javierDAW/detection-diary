# PEAK hunt H2 - Code page without a device-code grant, followed by a second sign-in from operator infrastructure

> Limits: based on ZeroBEC (2026-12-22). The panel address 94.154.32.198 is confirmed as the source of a second sign-in. The six related addresses are panels, with no published victim sign-in. The 10 minute gap below is our own starting value; the source only says that the two sign-ins were close together. Queries not run on real telemetry.

## Prepare

**Hypothesis.** If a user completed the fake e-sign flow, web logs show the document page and then the Microsoft 365 lookalike, Entra shows no device-code request, and the same account has two sign-ins close together, the second one from the operator address.

**ATT&CK.** T1557, T1539, T1550.004, T1078.004.

**Data sources.** Sentinel `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `MicrosoftGraphActivityLogs`; Defender XDR `DeviceNetworkEvents`; proxy logs with full URL; browser storage from the endpoint. Content: `sigma/02`, `sigma/03`, `kql/k2`, `suricata/demon_cookies_aitm_network_iocs_2026.rules`.

**Scope window.** 2026-12-11 to today.

## Execute

**Method.**

1. Run `kql/k2`. Any success from 94.154.32.198 is a confirmed lead. Review the joined Graph calls: `AppId`, `RequestMethod`, `RequestUri`, `ResponseStatusCode`.
2. Look for the same pattern from addresses nobody has published yet.

```kql
// Author: Jarmi
let gap = 10m;
union
    (SigninLogs | where TimeGenerated > ago(14d) | where tostring(ResultType) == "0"
        | project TimeGenerated, UserPrincipalName, IPAddress, UserAgent, AppDisplayName, Country = tostring(LocationDetails.countryOrRegion)),
    (AADNonInteractiveUserSignInLogs | where TimeGenerated > ago(14d) | where tostring(ResultType) == "0"
        | project TimeGenerated, UserPrincipalName, IPAddress, UserAgent, AppDisplayName, Country = tostring(parse_json(tostring(LocationDetails)).countryOrRegion))
| sort by UserPrincipalName asc, TimeGenerated asc
| extend PrevUser = prev(UserPrincipalName), PrevTime = prev(TimeGenerated), PrevIp = prev(IPAddress), PrevCountry = prev(Country), PrevUa = prev(UserAgent)
| where UserPrincipalName == PrevUser and IPAddress != PrevIp and TimeGenerated - PrevTime <= gap
| where isnotempty(Country) and isnotempty(PrevCountry) and Country != PrevCountry
| where IPAddress !in ("<add_corporate_vpn_and_proxy_egress_ips>")
| project TimeGenerated, UserPrincipalName, PrevIp, PrevCountry, IPAddress, Country, PrevUa, UserAgent, AppDisplayName
```

3. For each lead, check for a device-code request. An empty result fits Demon Cookies, because the code is made and checked in the browser. A hit points to a device-code kit such as DEBULL and needs a different response.

```kql
// Author: Jarmi
SigninLogs
| where TimeGenerated > ago(14d)
| where UserPrincipalName =~ "<add_user_upn>"
| where AuthenticationProtocol =~ "deviceCode"
| project TimeGenerated, IPAddress, AppDisplayName, ResultType, UserAgent
```

4. Confirm on the endpoint. Search the browser profile's local and session storage for `secureshare_active_sid` and the prefix `secureshare_client_`. Collect the profile early: session storage may disappear when the tab closes.
5. In proxy logs, order the requests per user: `/esign/secureshare.html`, POST to `office_poll.php`, `verify.html`, then an `f1maimigp.com` host. Do not treat `office_poll.php` alone as proof, since a DocuSign themed variant also calls it.

## Act

**Expected benign.** VPN or mobile network switches, cloud proxies and mail clients that sign in through another region. Real e-signature products also show verification codes. Compare user agent, network owner and the user's own account of events.

**Escalation.**
- Success from a published address: treat the session as stolen. Revoke sessions, reset the password, and go to H3 without waiting for more evidence.
- Lookalike page visited but no foreign sign-in found: revoke anyway. The absence may come from a missing non-interactive log.
- Unpublished address with the same sequence: preserve the logs and hunt for that address across all users.

**Hardening.**
- Require phishing-resistant authentication (FIDO2 security keys, passkeys or certificates), first for finance, executives and administrators.
- Require compliant or managed devices for Exchange Online and SharePoint where possible.
- Turn on non-interactive sign-in and Graph activity logs before the next incident; they cannot be recovered afterwards.
- Blocking the device-code flow is good practice but does not stop this kit.

## Knowledge

The code on the page is theatre: it builds trust, and Microsoft never sees it. A clean device-code log therefore says nothing about this kit. The shared fact is the token, so join sign-in and Graph records on the token identifier rather than on time or IP address.
