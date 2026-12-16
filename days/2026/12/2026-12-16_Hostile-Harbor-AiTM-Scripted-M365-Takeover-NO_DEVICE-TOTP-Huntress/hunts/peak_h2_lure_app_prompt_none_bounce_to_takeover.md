# PEAK hunt H2 - prompt=none lure-app bounce followed by relayed password and datacenter takeover

> Limits: derived from Huntress "Hostile Harbor phishing kit" (2026-12-14), corroborated by BleepingComputer (2026-12-15) and Cyber Security News. Huntress publishes only the first 8 characters of eleven lure-app client IDs (full GUIDs not published), the error codes (7000229, 50058; MFA wait 50074, 500121, 50203), the 1 to 7 minute gap and the residential-then-datacenter IP pattern. Not every lure uses the Microsoft bounce: SendGrid, Google, Smartsheet and OneDrive first hops leave no trace in the victim tenant. Queries not run on a real tenant.

## Prepare

**Hypothesis.** If a user clicked a Hostile Harbor lure that uses the Microsoft bounce, then the sign-in logs hold a failed sign-in (AADSTS7000229 with an active session, AADSTS50058 without; UserLoginFailed 7000229 in the Unified Audit Log) for an app ID the tenant has never seen, from the user's usual IP and browser, followed 1 to 7 minutes later by sign-ins for the same user from a different IP: first a residential proxy near the victim (password stage, possibly MFA wait errors 50074 / 500121 / 50203), then datacenter hosting (MFA stage and takeover).

**ATT&CK.** T1566.002 (Spearphishing Link), T1204.001 (Malicious Link), T1608.005 (Link Target), T1557 (Adversary-in-the-Middle), T1090.002 (External Proxy), T1078.004 (Cloud Accounts).

**Data sources.** `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `OfficeActivity` / `CloudAppEvents` (UserLoginFailed), `EmailEvents` + `EmailUrlInfo` for the lure. Detection content: `../kql/k2_lure_app_bounce_then_datacenter_takeover.kql`, `../sigma/02_entra_signin_hostile_harbor_lure_app_bounce.yml`, `../yara/hostile_harbor_aitm_landing_and_lure.yar` (rule 2, for exported mail), `../suricata/hostile_harbor_aitm_infrastructure.rules` (sid 9176000006, decrypted proxy only).

**Scope window.** 2026-09-01 to today; lure-app IDs are disposable, so also hunt for any never-seen app ID with 7000229.

## Execute

1. Run `kql/k2` over 7 days with a 30-day app baseline; then repeat with a longer lookback.
2. For every bounce, pull the lure from mail:

```kql
// Author: Jarmi
let lurePrefix = @"(9579c895|5d441f36|28e2122d|3b85114c|71489ddd|4b121d9e|801b82e7|db2d8342|0c017aa1|3957808d|b427f22f)";
EmailUrlInfo
| where Timestamp > ago(30d)
| where Url has "oauth2/v2.0/authorize" and Url has "prompt=none"
| where Url matches regex lurePrefix
| join kind=inner EmailEvents on NetworkMessageId
| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, Url, DeliveryAction
```

3. Enrich the follow-up IPs with ASN/hosting data: residential ISP near the victim for the password stage, hosting provider (Hostinger, Namecheap, Hyonix in the published set) for the takeover. Compare with the published takeover hosts `2a02:4780:75:359a::1` and `159.198.75.197`.
4. Check whether the sender is a real business contact whose own mailbox may be compromised (Huntress: lures come from compromised contacts with invoice, e-signature, shared-document or HR-handbook themes) and notify them.
5. Scan exported lure emails: `yara -r ../yara/hostile_harbor_aitm_landing_and_lure.yar ./mail_export/`.

## Expected results

- Benign: 50058 silent-SSO failures for known first-party apps, with no follow-up sign-in from a new IP.
- Suspicious: 7000229 / 50058 for an unseen app ID (or a published prefix), then within minutes a sign-in from a residential IP that is not the user's, MFA wait errors, and a successful sign-in from hosting infrastructure; H1 registration shortly after.

## False positives

- New multi-tenant SaaS apps the user tries for the first time (no follow-up sign-in from another IP).
- Travel or VPN switches inside the window (check the device ID and browser fingerprint continuity).

## Action on match

- Treat as account takeover: revoke sessions, reset password, remove attacker MFA methods (H1), review inbox rules and mailbox access (H3).
- Block the lure app ID tenant-wide (disable user consent / block the service principal if it was ever created) and purge the lure from all mailboxes.
- Report the lure app to Microsoft and the sender organization.

## Knowledge

A link to login.microsoftonline.com is not proof of safety: prompt=none with a failure redirect turns Microsoft's own endpoint into a trusted first hop. The tell is in the victim tenant, as a failed sign-in for an app that has no business there, minutes before the takeover.
