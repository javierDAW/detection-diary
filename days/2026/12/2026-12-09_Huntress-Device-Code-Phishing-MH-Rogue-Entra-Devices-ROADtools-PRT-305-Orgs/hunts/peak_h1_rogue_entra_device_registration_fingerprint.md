# PEAK hunt H1 - rogue Entra ID device registrations with ROADtools fingerprints

> Limits: derived from Huntress "Device code phishing and M365 registrations" (2026-12-03), corroborated by BleepingComputer (2026-12-03), Help Net Security (2026-12-04) and The Register (2026-12-04). Huntress publishes device name patterns, reported Windows builds, the registration user agent and sample MH- names. It does NOT attribute the activity to any actor and does not publish attacker command lines. Audit property names inside `TargetResources` vary by operation; the queries search the serialized JSON defensively. Queries not run on a real tenant.

## Prepare

**Hypothesis.** If a user in the tenant completed a device-code phish, then the Entra ID audit log holds a `Register device` / `Add device` event created by a script, not by a real Windows machine: device name `MH-` + 16 uppercase hex, `DESKTOP-` + 6/8 characters, `Device-` + 8 hex or `GraphSpy-Device`; a reported build of 10.0.19041.928 (ROADtools default; Windows 10 2004, out of servicing since 2021), 10.0.19045.2006, 10.0.19045.0 or 10.0.26100; no hardware identifiers; and, for Operation B, a second `DESKTOP-` device for the same account within 28 minutes.

**ATT&CK.** T1098.005 (Account Manipulation: Device Registration), T1588.002 (Obtain Capabilities: Tool - ROADtools), T1550.001 (Use Alternate Authentication Material: Application Access Token).

**Data sources.** Entra ID audit logs (Sentinel `AuditLogs`, or Graph `auditLogs/directoryAudits`); Entra device inventory (`Get-MgDevice`); Defender XDR alerts "Suspicious Entra device join or registration" (and its uncommon-user-agent variant). Detection content: `../kql/k1_auditlogs_rogue_device_registration_fingerprint.kql`, `../sigma/01_entra_device_registration_roadtools_default_build.yml`, `../sigma/02_entra_device_name_campaign_patterns.yml`, `../yara/huntress_device_code_phishing_roadtools_registration_artifacts.yar` (rule 2, for exported logs).

**Scope window.** At least 2026-11-01 to today (campaign active in November 2026, still running at publication). Extend to the audit retention limit; a rogue device keeps its PRT until deleted, so an old registration is still a live foothold.

## Execute

1. Run `kql/k1` over 30 days (or the full retention). Sort by `Score`; anything with `NameMH`, `RoadtoolsBuild` or `DsregUA` true is a priority.
2. Cross-check the live device inventory, because the audit log may already have rolled over:

```powershell
# Author: Jarmi
# Requires Microsoft.Graph.Identity.DirectoryManagement; scope Device.Read.All
Connect-MgGraph -Scopes "Device.Read.All"
Get-MgDevice -All -Property "id,deviceId,displayName,operatingSystem,operatingSystemVersion,trustType,physicalIds,registrationDateTime,approximateLastSignInDateTime" |
  Where-Object {
    $_.DisplayName -cmatch '^MH-[0-9A-F]{16}$' -or
    $_.DisplayName -match '^Device-[0-9A-Fa-f]{8}$' -or
    $_.DisplayName -eq 'GraphSpy-Device' -or
    ($_.OperatingSystemVersion -in @('10.0.19041.928','10.0.19045.2006','10.0.19045.0','10.0.26100') -and $_.PhysicalIds.Count -eq 0)
  } |
  Select-Object DisplayName, OperatingSystemVersion, TrustType, RegistrationDateTime, ApproximateLastSignInDateTime, Id |
  Sort-Object RegistrationDateTime -Descending
```

3. For each hit, resolve the owner (`Get-MgDeviceRegisteredOwner -DeviceId <id>`) and check whether the owner ever enrolled a real device on that date (Intune enrollment, helpdesk ticket).
4. Compare MH- names against the Huntress sample list (MH-51FB898341CEA47A seen in 24 organizations, MH-AD72DAD766A59028 in 18, MH-4AE06D5094ABCAD7 in 17, MH-F80EA97CA5FB3E90 in 14, MH-8588A5E037F15197 in 11). A literal match is near-certain; a pattern-only match is still strong because 46 MH- names were reused across organizations.
5. If logs are exported for an IR case, scan the export: `yara -r ../yara/huntress_device_code_phishing_roadtools_registration_artifacts.yar ./export/`.

## Expected results

- Benign: devices with hardware identifiers, current builds, names that follow the corporate naming standard and an Intune enrollment record.
- Suspicious: MH- / Device- / GraphSpy-Device names; build 10.0.19041.928; empty `physicalIds`; a burst of two devices per account within 28 minutes; registration a few minutes before a Defender "device code phishing" incident (Huntress sample: device registered 02:39:15 UTC, incident 02:44:19 UTC).

## False positives

- Real Windows 10 22H2 (19045) and Windows 11 24H2 (26100) devices: never act on build alone.
- Authorised ROADtools use by a red team (same build and UA by default).
- Bring-your-own-device registrations from personal PCs named DESKTOP-xxxxxxx.

## Action on match

- Delete (not just disable) the rogue device in Entra ID: Huntress states a password reset alone does not remove access.
- Revoke the user's sessions (`Revoke-MgUserSignInSession`), reset credentials, audit MFA methods and inbox rules, then run H2 and H3 for the same account.
- Block the device code flow with Conditional Access, require MFA for device registration and lower the per-user device limit.

## Knowledge

Tooling defaults are fingerprints. ROADtools reports a fixed Windows build and user agent unless the operator changes them; one campaign reused hardcoded device names across hundreds of tenants. When an attacker fabricates an endpoint, look for the attributes a real machine always has (hardware identifiers, current patch level, MDM enrollment) and a script never bothers to fake.
