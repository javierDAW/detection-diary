# PEAK hunt H2 - VPN-lookalike credential phishing and real-time OTP relay sign-ins

> Limits: derived from press and court-record reporting on the Chaos ransomware affiliate arrests (BleepingComputer 2026-11-18, Help Net Security 2026-11-19, LeMagIT court records via World Today Journal 2026-11-21); no phishing domain, kit or IP was published; queries not run on real telemetry. Generic, low-confidence hunting logic.

## Prepare

**Hypothesis.** If the crew phished a user with a page impersonating the corporate VPN portal and relayed the one-time code in real time (as in the Warren Oil case, where an employee typed credentials into a phishing page and the attackers obtained a 2FA code), then within minutes of the user's legitimate sign-in a second successful sign-in for the same user appears from a different country / ASN / unknown device, possibly followed by registration of a new MFA method or device.

**ATT&CK.** T1566.002 (Spearphishing Link), T1566.004 (Spearphishing Voice), T1111 (Multi-Factor Authentication Interception), T1078 (Valid Accounts), T1133 (External Remote Services), T1098.005 (Device Registration).

**Data sources.** Microsoft Sentinel `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AuditLogs` (`kql/k2_otp_relay_two_geos_and_new_mfa_method_signins.kql`); VPN concentrator authentication logs (RADIUS / SAML assertions with source IP); web proxy and DNS logs for newly registered domains resembling the VPN portal name; `EmailEvents` for messages carrying such links.

**Scope window.** 14 days; extend to 30 days for VPN logs.

## Execute

1. Run `kql/k2`. Sort by `MfaChangeNearby` then `SecondTime`. A second sign-in from a new country within 15 minutes, on an unknown device or with a different browser/OS, is the core signal.
2. In the VPN log, look for the same user authenticating from two public IPs within minutes, or an OTP accepted from an IP that never appeared for that user.
3. Hunt lookalike portal domains in proxy/DNS logs: names containing the company name plus `vpn`, `remote`, `access`, `secure`, `portal`, or the VPN vendor name, first seen in the last 30 days.

```kql
// Author: Jarmi
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where isnotempty(RemoteUrl)
| where RemoteUrl has "<add_company_keyword>" and RemoteUrl has_any ("vpn", "remote", "access", "secure", "portal", "sso", "login")
| where not(RemoteUrl endswith "<add_corporate_domain>")
| summarize FirstSeen = min(Timestamp), Devices = dcount(DeviceId), Users = make_set(InitiatingProcessAccountName, 20) by RemoteUrl
| order by FirstSeen desc
```

4. For each candidate user, check `AuditLogs` for new security info or device registration and `AADNonInteractiveUserSignInLogs` for token refreshes from the second IP.

## Expected results

- Clean: geo changes explained by corporate VPN egress, cloud proxies or travel; no new MFA method; no lookalike domains.
- Compromised: user hits a lookalike VPN page, then two successful sign-ins in different countries minutes apart, the second one from an unmanaged device, often followed by MFA method registration or VPN session from a hosting provider IP.

## False positives

- Split-tunnel VPN and cloud security proxies that change the apparent country.
- Users signing in from a phone on mobile data and a laptop on corporate network at the same time (same country usually).

## Action on match

- Revoke all sessions and refresh tokens, reset password, remove newly registered MFA methods and devices, terminate the VPN session for the second IP.
- Block the lookalike domain and the second IP; report the phishing domain to the registrar / hosting provider.
- Move the account to phishing-resistant MFA (FIDO2 / certificate-based); OTP codes can be relayed by a live operator.
- Pivot to H1 (remote tool on that user's device) and H3 (staging on systems the account reached).

## Knowledge

OTP-based MFA protects against password reuse, not against a live operator relaying the code. The tell is temporal and spatial: two sessions, minutes apart, different networks. Phishing-resistant MFA bound to the origin is the durable fix.
