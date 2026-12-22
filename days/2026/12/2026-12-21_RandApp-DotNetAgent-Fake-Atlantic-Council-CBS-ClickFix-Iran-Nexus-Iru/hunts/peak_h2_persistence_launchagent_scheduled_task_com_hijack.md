# PEAK hunt H2 - RandApp persistence: LaunchAgent, scheduled task and COM hijack

> Limits: names, paths and hashes come from Iru reporting (2026-12-18). The operator can change them, so step 4 hunts the behaviour without names. DLL sideloading through `DataExchangeHost.exe` is suspected by the vendor, not confirmed. The task name alone does not confirm compromise. Commands and queries were not run on affected hosts.

## Prepare

**Hypothesis.** A host where the pasted command ran keeps at least one persistence artifact: on macOS the LaunchAgent `com.updatechecker.myrandapp` (StartInterval 300 seconds); on Windows the task "Check System Updates" that runs `DataExchangeHost.exe` beside `umpdc.dll` every 5 minutes, or a per-user COM override that loads `C:\ProgramData\comdll.dll`.

**ATT&CK.** T1543.001 (Launch Agent), T1053.005 (Scheduled Task), T1546.015 (Component Object Model Hijacking), T1574.002 (DLL Side-Loading, suspected).

**Data sources.**
- Defender XDR `DeviceRegistryEvents`, `DeviceFileEvents`, `DeviceEvents`, `DeviceProcessEvents` (`kql/k1_randapp_windows_persistence_registry_files_task.kql`).
- `sigma/01`, `sigma/02` and `sigma/03` on macOS file, Windows registry and process telemetry.
- Live response or MDM scripts for the point-in-time checks below, because event retention may be shorter than the campaign (first delivery 2026-07-05).
- `yara/randapp_dotnetagent_artifacts.yar` for collected files (low confidence, no sample reviewed).

## Execute

**Method.**
1. Run `kql/k1`. Devices with two or more signals come first.
2. Check Windows hosts directly:

```powershell
# Author: Jarmi
# Read-only checks; run elevated so that all loaded user hives are visible
Get-ScheduledTask | Where-Object {
  $_.TaskName -eq 'Check System Updates' -or ($_.Actions.Execute -match 'DataExchangeHost\.exe')
} | Select-Object TaskPath, TaskName, @{n='Run';e={$_.Actions.Execute}}, @{n='Repeat';e={$_.Triggers.Repetition.Interval}}

$clsid = '{58FB76B9-AC85-4E55-AC04-427593B1D060}'
Get-ChildItem Registry::HKEY_USERS | ForEach-Object {
  $k = "Registry::$($_.Name)\Software\Classes\CLSID\$clsid\InprocServer32"
  if (Test-Path $k) { [pscustomobject]@{ Key = $k; Value = (Get-ItemProperty $k).'(default)' } }
}

'umpdc.dll','comdll.dll','aa.xml','DataExchangeHost.exe' | ForEach-Object { Join-Path $env:ProgramData $_ } |
  Where-Object { Test-Path $_ } | ForEach-Object { Get-FileHash $_ -Algorithm SHA256 }
```

3. Check macOS hosts directly:

```bash
# Author: Jarmi
# Read-only checks; run as root to see all users
for h in /Users/*; do
  ls -lT "$h/Library/LaunchAgents/com.updatechecker.myrandapp.plist" \
         "$h/Library/Application Support/updatecheckerApp/" 2>/dev/null
done
ls -lT /tmp/updatechecker.out /tmp/updatechecker.err 2>/dev/null
ps -axo pid,ppid,user,lstart,command | grep -iE 'updatechecker|myrandapp' | grep -v grep
```

4. Hunt the behaviour without the names, then stack by rarity across the fleet:
   - LaunchAgents in user folders with a StartInterval of 600 seconds or less whose program is unsigned or sits in `~/Library/Application Support`.
   - Scheduled tasks that repeat every 5 minutes or less and run a file directly in `C:\ProgramData`.
   - Any `InprocServer32` value under a user's `Software\Classes\CLSID` that points into `C:\ProgramData`.
5. For the CLSID, compare the per-user value with the machine-wide registration under `HKLM\Software\Classes\CLSID`. A per-user value takes precedence for processes that run at medium integrity.

## Act

**Expected benign.**
- Software updaters and backup agents with short LaunchAgent intervals; they are normally signed and present on many hosts.
- In-house tasks with the generic name "Check System Updates" that run a known tool.
- Per-user COM registrations of collaboration or cloud storage clients, normally under `AppData` or `Program Files`.
- `DataExchangeHost.exe` in the Windows system directories.

**Escalation.**
- One artifact with a published hash, the campaign LaunchAgent, or the CLSID override to `ProgramData` is enough to open an incident.
- The task name without `DataExchangeHost.exe` or a `ProgramData` file is a lead: check the task action first.
- Collect before cleaning: task XML, plist, binaries, the user's registry hive, memory if possible, and proxy logs. The backdoor runs shell commands and moves files, so review what was executed and uploaded.
- Remove all persistence points in one step. Clearing only the task leaves the COM hijack in place.

## Knowledge

The Windows branch has two independent persistence points and the macOS branch one. The names imitate update software, so rarity, signature and location separate them from real updaters better than the name does.
