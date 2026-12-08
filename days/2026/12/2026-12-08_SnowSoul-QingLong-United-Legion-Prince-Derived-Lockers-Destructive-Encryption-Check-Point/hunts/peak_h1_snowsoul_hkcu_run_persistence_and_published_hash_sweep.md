# PEAK hunt H1 - SnowSoul .NET HKCU Run persistence and estate-wide sweep for the published locker and note hashes

> Limits: derived from Check Point "SnowSoul brings multiple ransomware lockers under a new extortion brand" (2026-12-03), the Cyber Security News IOC table (2026-12-07) and Threadlinqs TL-2026-7595. Only the two .NET SnowSoul builds persist, through HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run; sources disagree on whether "UpdateTask" is the value name and "SnowSoul" the data, or whether both are value names, so every query accepts either form. The executable path stored as Run data is NOT published. Go SnowSoul and QingLong builds have no reported persistence. Queries not run on real telemetry.

## Prepare

**Hypothesis.** If a SnowSoul / QingLong affiliate ran a locker in our estate, then at least one host carries one of the seven published executable SHA-256 values or one of the six ransom-note hashes on disk, and hosts hit by a .NET SnowSoul build also carry a per-user Run value named UpdateTask and/or SnowSoul (or a Run value whose data contains SnowSoul) that re-launches the locker at logon.

**ATT&CK.** T1547.001 (Registry Run Keys / Startup Folder), T1112 (Modify Registry), T1486 (Data Encrypted for Impact).

**Data sources.** Defender XDR `DeviceFileEvents`, `DeviceProcessEvents`, `DeviceRegistryEvents` (`kql/k1_snowsoul_qinglong_hash_sweep_and_hkcu_run_persistence.kql`); Sysmon EID 13 (registry value set) via `sigma/01_snowsoul_hkcu_run_value_updatetask_or_snowsoul.yml`; Sysmon EID 11 for notes via `sigma/02_snowsoul_qinglong_ransom_note_written.yml`; offline NTUSER.DAT hives from imaged hosts; YARA (`yara/snowsoul_qinglong_notes_prin_marker_and_published_hashes.yar`, rule 3) for file-share and backup sweeps.

**Scope window.** Since 2025-09-01 (operation active since September 2025) where retention allows; at least 30 days on EDR.

## Execute

1. Run `kql/k1` across the tenant. Any Part A hit (hash on disk or executed) is a confirmed incident; Part B with value name or data SnowSoul is high confidence; UpdateTask alone is medium and needs the data path checked.
2. Live per-user Run review on suspect hosts (every loaded user hive):

```powershell
# Author: Jarmi
Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.Name -match 'S-1-5-21-[\d-]+$' } | ForEach-Object {
  $k = "Registry::$($_.Name)\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
  if (Test-Path $k) {
    $p = Get-ItemProperty $k
    $p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' -and ($_.Name -in 'UpdateTask','SnowSoul' -or "$($_.Value)" -match 'SnowSoul') } |
      ForEach-Object { [pscustomobject]@{ Sid = $_.PSParentPath; Name = $_.Name; Data = $_.Value } }
  }
}
```

3. Offline: parse NTUSER.DAT with RECmd (`RECmd.exe -f NTUSER.DAT --kn "Software\Microsoft\Windows\CurrentVersion\Run" --csv out`) and filter value names / data for UpdateTask or SnowSoul.
4. For every Run data path found, hash the target (`Get-FileHash -Algorithm SHA256`) and compare against the seven executable hashes in `iocs.csv`; record the folder (not published by any source - this is new intel worth sharing).
5. Sweep file servers and backup repositories with YARA rule 3 and rule 1 (`yara -r -p 8 snowsoul_qinglong_notes_prin_marker_and_published_hashes.yar \\fileserver\share`) to find the locker and notes on shares that EDR does not cover.

## Expected results

- Benign: no hash hits; any UpdateTask Run value points to a signed vendor updater in Program Files or a known per-user install path.
- Malicious: a Run value UpdateTask and/or SnowSoul whose data points to an unsigned .NET executable in a user-writable folder, matching a published hash or co-occurring with SnowSoul.txt / qinglong.txt notes.

## False positives

- Third-party updaters that register a per-user Run value literally named UpdateTask.
- SOC sandboxes and IR evidence shares that hold the samples or notes (exclude via `<add_known_analysis_hosts>`).

## Action on match

- Isolate the host; do NOT reboot before memory capture (see H2: QingLong v3 leaves key material in memory, and a reboot also triggers the Run value and re-launches the locker).
- Remove the Run value only after the binary and hive are collected; preserve the binary for hash and family confirmation.
- Pivot from the user SID that owns the Run value to that account's recent logons (H3) to find how the operator got in.

## Knowledge

Hash sweeps are cheap and decay fast, but these lockers are commodity builds reused across affiliates, so exact hashes still pay off for weeks. When sources disagree on a registry artifact (name vs data), detect both forms rather than guessing; HKCU persistence also tells you which user context the operator had.
