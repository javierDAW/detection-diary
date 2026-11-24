# PEAK hunt H3 - pre-encryption staging: large outbound transfers, backup / shadow copy tampering and mass file rename

> Limits: derived from press and court-record reporting on the Chaos ransomware affiliate arrests (BleepingComputer 2026-11-18, Help Net Security 2026-11-19, LeMagIT court records via World Today Journal 2026-11-21); the exfil tool, ransom note name and encrypted-file extension were NOT published; queries not run on real telemetry. Generic, low-confidence hunting logic.

## Prepare

**Hypothesis.** If the crew reached the impact phase (data theft such as 1.4 TB, then encryption and a crypto ransom demand under publication threat), then in the hours before encryption one or more hosts show unusually large outbound transfers to public IPs, followed by deletion of shadow copies or backup catalogs, and then a burst of file renames that change the extension.

**ATT&CK.** T1041 (Exfiltration Over C2 Channel), T1567 (Exfiltration Over Web Service), T1490 (Inhibit System Recovery), T1486 (Data Encrypted for Impact), T1657 (Financial Theft).

**Data sources.** Defender XDR `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents` (`kql/k3_pre_encryption_staging_backup_tampering_and_mass_rename.kql`), Sysmon EID 1 (`sigma/03_*`), firewall / NetFlow byte counters, backup console audit logs (job deletion, retention change, credential use).

**Scope window.** 7 days for the endpoint join; 30 days for egress baselines per host.

## Execute

1. Run `kql/k3`. Any device with `backup_tamper` is priority; devices with two or more signals are critical.
2. Baseline egress: for each server, compare the last 7 days of outbound bytes to its 30-day median; flag hosts above 10x, especially file servers and ERP / database hosts that normally do not upload.
3. Check the backup platform audit log for deleted jobs, shortened retention, disabled immutability or logins from unusual accounts.
4. On a candidate host, confirm shadow copy state and recent recovery changes:

```powershell
# Author: Jarmi
vssadmin list shadows
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='VSS'; StartTime=(Get-Date).AddDays(-7)} -ErrorAction SilentlyContinue |
  Select-Object TimeCreated, Id, Message -First 50
bcdedit /enum '{current}' | Select-String 'recoveryenabled|bootstatuspolicy'
```

5. Sample renamed files: identical new extension across many folders, unreadable content (high entropy) and a small text/HTML file dropped per folder (sweep with `yara/chaos_affiliates_generic_rat_installer_and_extortion_note.yar`, rule `Generic_DoubleExtortion_Ransom_Note_Text`).

## Expected results

- Clean: backup software pruning shadows on schedule, sync clients renaming files, large uploads tied to known backup or cloud migration jobs.
- Compromised: an off-hours egress spike from a file server, then vssadmin / wbadmin deletions run by an interactive or newly used admin account, then hundreds of renames per minute with a new extension.

## False positives

- Backup and storage software managing VSS; cloud migration and archive uploads.
- Build systems and media tools that rename many files.

## Action on match

- Isolate affected hosts at the network layer immediately (stop both exfil and encryption spread); disable the accounts involved and protect backup consoles (break-glass credentials, verify immutable copies offline).
- Preserve the egress evidence (firewall logs, destination IPs, byte counts) to scope the stolen data for the double-extortion and notification decision.
- Do not pay or negotiate without legal counsel and law-enforcement contact; in this case the FBI and Ukrainian police were investigating the group.

## Knowledge

Double extortion means encryption is the last step, not the first: exfiltration and recovery inhibition come first and are both loud in telemetry if anyone looks. Catching the egress spike or the shadow copy deletion buys the hours that decide whether this is a breach notification or a full outage.
