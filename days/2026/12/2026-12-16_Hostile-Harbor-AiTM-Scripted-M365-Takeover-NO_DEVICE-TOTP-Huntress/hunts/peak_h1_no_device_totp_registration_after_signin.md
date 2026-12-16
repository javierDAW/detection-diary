# PEAK hunt H1 - attacker software TOTP authenticator (NO_DEVICE) registered minutes after an AiTM sign-in

> Limits: derived from Huntress "Hostile Harbor phishing kit" (2026-12-14), corroborated by BleepingComputer (2026-12-15) and Cyber Security News. Huntress publishes the authenticator name NO_DEVICE, its type (2, SoftwareTokenActivated), the registration path (My Sign-Ins / Account Controls V2) and the timing (as little as 18 seconds after the first sign-in, median 3.5 minutes to reuse by a separate system). It does NOT publish the registration API paths or the kit user agents, and the audit property that holds the authenticator name varies by operation, so the queries search the serialized JSON. Queries not run on a real tenant.

## Prepare

**Hypothesis.** If a user in the tenant was phished through Hostile Harbor, then within seconds to minutes of the first successful takeover sign-in the Entra ID audit log holds a security-info registration of a software TOTP authenticator named `NO_DEVICE`, initiated from an IP that is not the user's usual one, and that method is still present after any password reset.

**ATT&CK.** T1098.005 (Account Manipulation: Device Registration), T1557 (Adversary-in-the-Middle), T1550.001 (Application Access Token), T1078.004 (Cloud Accounts).

**Data sources.** Entra ID audit logs (Sentinel `AuditLogs`, Graph `auditLogs/directoryAudits`), Entra sign-in logs (`SigninLogs`), live authentication-method inventory (Graph `users/{id}/authentication/methods`). Detection content: `../kql/k1_signin_then_security_info_registration_no_device.kql`, `../sigma/01_entra_authenticator_no_device_totp_registration.yml`.

**Scope window.** At least 2026-09-01 to today (kit first captured September 2026; its main server appears in detections since February 2026, so extend to retention if possible). A registered TOTP method is persistent; an old registration is still a live foothold.

## Execute

1. Run `kql/k1` over 14 days, then widen to the audit retention. Any row with `NoDevice = true` is an incident.
2. Check the live method inventory, because audit retention may have rolled over:

```powershell
# Author: Jarmi
# Requires Microsoft.Graph.Identity.SignIns; scope UserAuthenticationMethod.Read.All
Connect-MgGraph -Scopes "UserAuthenticationMethod.Read.All","User.Read.All"
Get-MgUser -All -Property "id,userPrincipalName" | ForEach-Object {
  $u = $_
  Get-MgUserAuthenticationSoftwareOathMethod -UserId $u.Id -ErrorAction SilentlyContinue | ForEach-Object {
    [pscustomobject]@{ UPN = $u.UserPrincipalName; MethodId = $_.Id; Type = 'softwareOath' }
  }
  Get-MgUserAuthenticationMicrosoftAuthenticatorMethod -UserId $u.Id -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -eq 'NO_DEVICE' } | ForEach-Object {
      [pscustomobject]@{ UPN = $u.UserPrincipalName; MethodId = $_.Id; Type = 'authenticator NO_DEVICE' }
    }
}
```

3. For every software OATH method, compare its creation time (audit log) with the user's sign-ins: a method created within minutes of a sign-in from a hosting provider IP is suspect even if the name differs (the name is trivially changed in a later build).
4. For confirmed hits, pivot to H2 (how the session was obtained) and H3 (what the operator did next, other identities on the same IP).

## Expected results

- Benign: TOTP registrations during onboarding from corporate egress IPs, with the user's normal browser and a helpdesk or MFA-campaign record.
- Suspicious: `NO_DEVICE` in the audit record; registration 18 seconds to a few minutes after a successful sign-in from a datacenter IP; the same registering IP for several identities in one day; registration through My Sign-Ins / Account Controls V2 right after a password-stage sign-in from a residential proxy.

## False positives

- Users enrolling a third-party TOTP app immediately after first login (timing alone is not enough; require name or IP evidence).
- Automated MFA provisioning tooling (allowlist its service principal and IP).

## Action on match

- Delete the `NO_DEVICE` (or any unexplained software OATH) method; Huntress states it survives a password reset.
- Revoke sessions (`Revoke-MgUserSignInSession`), reset the password, review all remaining methods, inbox rules (`.`, `..`, `...`), SharePoint and admin activity.
- Require phishing-resistant MFA (FIDO2 / passkeys / Windows Hello) and restrict security-info registration with Conditional Access (trusted location or compliant device).

## Knowledge

AiTM kits do not stop at stealing a session cookie: they convert a short-lived session into durable MFA by enrolling their own authenticator. The remediation checklist after any AiTM case must include the MFA method inventory, not only the password and the sessions.
