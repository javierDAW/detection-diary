# PEAK hunt H1 - ClickFix command in the Run dialog that leads to vclreg.exe

> Limits: derived from Elastic Security Labs reporting (Daniel Stepanic and Jia Yu Chan, 2026-12-18) and coverage by The Hacker News. The full lure command lines are not reproduced in the material used here, so the generic parts of this hunt are low confidence. Queries were not run on real telemetry.

## Prepare

**Hypothesis.** A user visited a compromised WordPress site that KongTuke uses to show a ClickFix lure, and pasted a command into the Run dialog. The command used curl.exe, bitsadmin or `cmd /v /c` to fetch a bootstrap script. The script then saved a signed Embarcadero binary as `vclreg.exe` and the module as `vclx370.dat` or `vclx370.bpl` in the user's Themes folder, and ran the host with `-q`.

**ATT&CK.** T1189 (Drive-by Compromise), T1204.004 (Malicious Copy and Paste), T1059.003 (Windows Command Shell), T1105 (Ingress Tool Transfer), T1574.002 (DLL Side-Loading).

**Data sources.**
- Defender XDR `DeviceProcessEvents` and `DeviceRegistryEvents` (`kql/k2_suomirat_clickfix_run_dialog_and_bootstrap.kql`).
- Sysmon EID 1 (`sigma/01` and `sigma/02`) and the user registry hive (RunMRU key).
- Proxy or Suricata logs for `/ue/c/`, `/ue/x/` and `/ue/b/` (sids 3185100003 and 3185100004).

**Scope window.** The last 30 days, or more if retention allows. Unit 42 documented an earlier variant in August 2026, which used `mozglue.dll` with a signed Firefox `plugin-container.exe`; this hunt does not cover that chain.

## Execute

**Method.**
1. Run `kql/k2`. Priority 1 to 3 rows need a case each. Priority 4 rows are leads for any ClickFix lure.
2. Look for a download tool started by explorer.exe and a new executable in the Themes folder soon after. This version uses no published name:

```kql
// Author: Jarmi
// Low confidence: download tool from explorer.exe, then an executable written under Themes within 15 minutes
let fetch = DeviceProcessEvents
    | where Timestamp > ago(30d)
    | where InitiatingProcessFileName =~ "explorer.exe" and FileName in~ ("curl.exe", "bitsadmin.exe", "cmd.exe")
    | project FetchTime = Timestamp, DeviceId, DeviceName, AccountName, ProcessCommandLine;
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType in ("FileCreated", "FileRenamed") and FolderPath has @"\AppData\Roaming\Microsoft\Windows\Themes"
| where FileName endswith ".exe" or FileName endswith ".dll" or FileName endswith ".bpl" or FileName endswith ".dat"
| project FileTime = Timestamp, DeviceId, FileName, FolderPath, SHA256, Writer = InitiatingProcessFileName
| join kind=inner fetch on DeviceId
| where FileTime between (FetchTime .. (FetchTime + 15m))
| project FetchTime, FileTime, DeviceName, AccountName, ProcessCommandLine, Writer, FolderPath, SHA256
| order by FetchTime asc
```

3. For each lead, list the signer and original file name of the host binary. A signed Embarcadero file with the name `vclreg.exe` in a user profile is the anomaly:

```kql
// Author: Jarmi
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FolderPath has @"\AppData\Roaming\Microsoft\Windows\Themes"
| project Timestamp, DeviceName, AccountName, FileName, ProcessVersionInfoOriginalFileName, ProcessVersionInfoCompanyName, ProcessCommandLine, SHA256
| order by Timestamp asc
```

4. On the host, read the RunMRU values of the user:

```powershell
# Author: Jarmi
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU'
```

5. Find the site that showed the lure: check browser history and proxy logs for the minutes before the command. The loader can come from the site itself, under `/asset-cache/fjs`.

## Act

**Expected benign.**
- Administrators and developers who paste curl or bitsadmin commands.
- Delphi or C++Builder workstations with files that carry the vclx370 name inside the product folder.
- Theme files, wallpapers and `slideshow.ini` in the Themes folder. Executables there are not expected.

**Escalation.**
- Escalate at once if `vclreg.exe` ran from the Themes folder or if a command named a published domain. Isolate the host, take a memory image, then continue with H2 and H3.
- If the command ran but no file was written, keep the case open until proxy logs show whether the bootstrap script was delivered.
- If the lure site belongs to your organization, treat it as a separate web server incident. Look for polls of `glegchner[.]com/ads.php` and review recent changes in third-party widgets.

## Knowledge

A signed host binary moves the trust decision to the module it loads. The path and the renamed file are stronger signals than the signature. ClickFix also removes the browser from the process tree: the parent is explorer.exe, so the web session must be linked by time.
