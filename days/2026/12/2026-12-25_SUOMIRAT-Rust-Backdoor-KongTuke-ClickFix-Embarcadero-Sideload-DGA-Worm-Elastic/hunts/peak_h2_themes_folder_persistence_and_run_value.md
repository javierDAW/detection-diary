# PEAK hunt H2 - Persistence and working files under the Themes folder

> Limits: derived from Elastic Security Labs reporting (2026-12-18). The report names the persistence locations that the implant supports, but the value and task names chosen by an operator are not known, apart from the fallback name ThemeCache. Generic parts are low confidence. Queries were not run on real telemetry.

## Prepare

**Hypothesis.** SUOMIRAT runs on a host and keeps its files in `%APPDATA%\Microsoft\Windows\Themes\`. It survives a logon through the fallback Run value `ThemeCache`, the startup script `ThemeCache.cmd`, or another persistence point that the operator set with the `persist` task. In browser mode it uses the folder `%LOCALAPPDATA%\Microsoft\Windows\Explorer\b0`, where it also keeps the Node.js monitoring log.

**ATT&CK.** T1547.001 (Registry Run Keys / Startup Folder), T1574.002 (DLL Side-Loading), T1055 (Process Injection), T1620 (Reflective Code Loading).

**Data sources.**
- Defender XDR `DeviceFileEvents`, `DeviceRegistryEvents`, `DeviceEvents` (`kql/k3_suomirat_files_persistence_and_mutex_hunt.kql`, query 1).
- Sysmon EID 11 and EID 13 (`sigma/03` and `sigma/04`).
- Autoruns output, scheduled task export and a memory image for confirmed hosts.
- `yara/suomirat_loader_and_artifacts.yar` on user profiles and on unpacked memory regions.

**Scope window.** The last 30 days in telemetry. Files and registry values on disk can be older, so also sweep live hosts.

## Execute

**Method.**
1. Run query 1 of `kql/k3`. Rows with `generic_name` (`t`, `success.txt`) count only next to another hit on the same host.
2. Look for any autostart value that points into the Themes folder or the b0 folder, whatever its name:

```kql
// Author: Jarmi
// Medium confidence: autostart data that points into the implant folders
DeviceRegistryEvents
| where Timestamp > ago(30d)
| where ActionType == "RegistryValueSet"
| where RegistryKey has_any (@"\CurrentVersion\Run", @"\CurrentVersion\RunOnce", @"\CurrentVersion\Winlogon", @"\Active Setup\Installed Components")
    or RegistryValueName =~ "UserInitMprLogonScript"
| where RegistryValueData has_any (@"Microsoft\Windows\Themes", @"Microsoft\Windows\Explorer\b0", "vclreg", "ThemeCache")
| project Timestamp, DeviceName, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName, InitiatingProcessAccountName
| order by Timestamp asc
```

3. Sweep live hosts. Run it in the context of each user, or load the user hives first:

```powershell
# Author: Jarmi
$themes = Join-Path $env:APPDATA 'Microsoft\Windows\Themes'
$b0 = Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\Explorer\b0'
Get-ChildItem $themes -Force -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Extension -in '.exe', '.dll', '.bpl', '.dat', '.cmd', '.tmp' -or $_.Name -in 't', 'v.txt', 'success.txt' } |
    Get-FileHash -Algorithm SHA256
Test-Path $b0
Test-Path 'C:\somedaysomeyear.VON'
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name ThemeCache -ErrorAction SilentlyContinue
Get-ScheduledTask | Where-Object { ($_.Actions.Execute + ' ' + $_.Actions.Arguments) -match 'vclreg|vclx370|vclimg370|ThemeCache|Windows\\Themes' }
Get-ChildItem (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup') -Force
```

4. Check for browser mode. The implant patches the entry point of `msedge.exe` and maps its module into the browser. Low confidence, because the parent process and the command line are not published:

```kql
// Author: Jarmi
// Low confidence: Edge started by the host binary or with the b0 folder in its command line
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName =~ "msedge.exe"
| where InitiatingProcessFileName =~ "vclreg.exe" or ProcessCommandLine has @"\Explorer\b0"
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessFolderPath, ProcessCommandLine
| order by Timestamp asc
```

5. In a memory image, search process environments for `SUOMI_AGENT`, `SUOMI_BROWSER`, `SUOMI_WORKER`, `SUOMI_H` and `SUOMI_K`. `SUOMI_H` holds the C2 host. List mutexes with the form `Global\<hash>`; the value depends on the computer name.

## Act

**Expected benign.**
- `thumbcache_idx.db` directly in `%LOCALAPPDATA%\Microsoft\Windows\Explorer\` is a normal Windows file. Only the copy in `b0` is of interest.
- Theme files and cached wallpapers in the Themes folder.
- Desktop customization tools with their own Run values.

**Escalation.**
- Escalate on any published file name in the Themes folder, on the `ThemeCache` value, or on the b0 log.
- Collect before you clean: the config file `t`, the log `v.txt`, the b0 folder, the Run key and a memory image.
- Review every persistence point listed in the report, not only the Run key. Include Office STARTUP and XLSTART folders, Group Policy scripts and NETLOGON or SYSVOL.
- If the b0 log shows Node.js activity, check the host for a second infection. Elastic assesses with high confidence that the monitor targets NodeSnake and InterlockRAT.

## Knowledge

Attackers borrow names from the folder they hide in. `ThemeCache` and `thumbcache_idx.db` look normal until you compare them with a clean host. A baseline of file types per folder finds this without any indicator: a Themes folder has no reason to hold executables.
