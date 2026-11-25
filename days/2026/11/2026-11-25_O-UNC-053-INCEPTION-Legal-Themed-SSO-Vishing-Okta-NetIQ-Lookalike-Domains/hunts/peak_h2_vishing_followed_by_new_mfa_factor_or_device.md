# PEAK hunt H2 - vishing-assisted SSO sign-in followed by a new MFA factor or device

> Limits: derived from Okta Threat Intelligence reporting on cluster O-UNC-053 as relayed by The Hacker News and Help Net Security (2026-11-24); the kit relays credentials and one-time passcodes and the caller coaches the victim into approving push MFA; it does not defeat passkeys or Okta FastPass. No attacker IP, ASN or user agent was published; queries not run on real telemetry. Generic, low-confidence hunting logic.

## Prepare

**Hypothesis.** If an employee was talked through a lookalike Okta or NetIQ / OpenText Access Manager sign-in page, then the identity provider shows an MFA-satisfied sign-in (push or OTP) from a network or ASN never seen for that user, and within 30 minutes the attacker registers a new MFA factor or device to keep access independent of the victim.

**ATT&CK.** T1078.004 (Valid Accounts: Cloud Accounts), T1111 (Multi-Factor Authentication Interception), T1621 (Multi-Factor Authentication Request Generation), T1566.004 (Spearphishing Voice).

**Data sources.** Okta System Log (`sigma/03_okta_new_device_or_factor_enrolment_after_push_approval.yml`; event types `user.session.start`, `user.authentication.auth_via_mfa`, `user.mfa.factor.activate`, `user.mfa.factor.reset_all`, `system.push.send_factor_verify_push`), Entra ID `SigninLogs` + `AuditLogs` (`kql/k2_push_approved_signin_new_network_then_new_mfa_method.kql`), telephony call detail records, helpdesk tickets.

**Scope window.** 7 days; 30-day baseline for known networks per user.

## Execute

1. Run `kql/k2` (Entra) and its Okta variant. Rows with `MinutesToRegistration` below 10 are priority.
2. In Okta, pull the full session for each candidate user:

```bash
# Author: Jarmi
OKTA="https://<your_org>.okta.com"; USER="<user@example.com>"
curl -s -H "Authorization: SSWS ${OKTA_API_TOKEN}" \
  "${OKTA}/api/v1/logs?since=$(date -u -d '-7 days' +%Y-%m-%dT%H:%M:%SZ)&filter=actor.alternateId+eq+%22${USER}%22&limit=1000" |
  jq -r '.[] | [.published, .eventType, .outcome.result, .client.ipAddress, .client.userAgent.rawUserAgent, .securityContext.asOrg] | @tsv'
```

3. Look for the sequence: push sent, push approved, `user.session.start` from a new IP / ASN, then factor activation or a new device enrolment. Note the `Referer` or `client.userAgent` if your Okta tier records it.
4. Check whether the user received an external call in the 60 minutes before the sign-in and whether a helpdesk ticket exists.
5. Interview the user: which number called, what was said, which page they visited (feed the domain back into H1).

## Expected results

- Clean: new factors enrolled from known corporate networks or during onboarding, each tied to a ticket.
- Compromised: push approved, session from a hosting or residential-proxy ASN, a new factor enrolled minutes later, followed by SaaS application access the user rarely uses (pivot to H3).

## False positives

- Phone replacement and travel; legitimate enrolment from home networks after a helpdesk-verified reset.

## Action on match

- Clear all user sessions and revoke tokens (Okta: Clear User Sessions + revoke OAuth tokens; Entra: `Revoke-MgUserSignInSession`), remove the attacker-enrolled factor, reset the password after verifying identity on a known number.
- Review and remove any OAuth grants, API tokens or app passwords created during the session.
- Move the population to phishing-resistant authenticators (FastPass / passkeys) and restrict factor enrolment to managed devices or trusted networks.

## Knowledge

Push and OTP are relayable by a human on the phone; the attacker only needs the victim to read or tap. The tell is the enrolment step that follows. Phishing-resistant authenticators bind to origin and are reported as not defeated by this kit.
