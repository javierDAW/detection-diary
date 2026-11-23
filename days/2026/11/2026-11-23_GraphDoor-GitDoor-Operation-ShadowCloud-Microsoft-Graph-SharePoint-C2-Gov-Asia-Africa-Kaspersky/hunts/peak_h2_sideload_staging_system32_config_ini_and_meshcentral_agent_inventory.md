# PEAK hunt H2 - sideload staging in System32 / dts\pc\apo4x and MeshCentral Agent inventory

> Limits: derived from vendor-published artifacts (Kaspersky GReAT, Operation ShadowCloud, 2026-11-17); no sample analysed; queries not run on real telemetry.

## Prepare

**Hypothesis.** If the ShadowCloud operator used a pre-existing MeshCentral Agent to stage GraphDoor or GitDoor, then (a) a MeshCentral Agent exists on the host, possibly hard-coded to `wss://27.102.66.162:443/agent.ashx`, and (b) a legitimate host executable, a loader DLL and an encrypted `config.ini` sit together in `C:\Windows\System32\` (`start.exe` + `sbiedll.dll` + `config.ini`) or `C:\Windows\System32\dts\pc\apo4x\` (`dtsapo4service.exe` + `python39.dll` + `config.ini`), registered as a service.

**ATT&CK.** T1219 (Remote Access Software), T1574.002 (DLL Side-Loading), T1543.003 (Windows Service), T1027 (Obfuscated Files or Information).

**Data sources.** `DeviceFileEvents` (`kql/k1_intel_log_logs_dat_and_sideload_staging_files.kql`), `DeviceImageLoadEvents` (`kql/k3_loader_dll_names_loaded_from_non_standard_paths_by_sideload_hosts.kql`), Sysmon EID 11 (`sigma/01_file_creation_in_programdata_intel_log_or_keylogger_logs_dat.yml`, `sigma/02_sideload_staging_config_ini_with_loader_dll_in_system32_or_dts_apo4x.yml`), service inventory, software inventory, network logs for 27.102.66.162 (`suricata/shadowcloud_graphdoor_gitdoor.rules` sid 9153001).

**Scope window.** All endpoints and servers; file-system state is point-in-time, telemetry 90 days if retained.

## Execute

1. Find staging folders and published hashes on disk (MD5 only was published):

```powershell
# Author: Jarmi
$md5 = @('74b025084026d8d9a64661bf995d835b','14ec33ea808e697870d00c5e434c2952','552f0a9cc5fc3755721fa49be05e8035',
         'be739a7036dc8e2ee8608fba13c8c3a4','84802caf2579cfe7a38f079a64a3cd22','d955d03104f988582cbd2967177693d3',
         '8b78ef5609d942036e93721d75bd1f29','32151547d912488ac5242731057170a3','3896d44bc6d517291c60ee3f70543a31',
         'e63ec733393e4e7e3424cbff918003a3')
$paths = @("$env:windir\System32\config.ini","$env:windir\System32\sbiedll.dll","$env:windir\System32\start.exe",
           "$env:windir\System32\python39.dll","$env:windir\System32\jli.dll","$env:windir\System32\dts\pc\apo4x")
Get-Item $paths -ErrorAction SilentlyContinue | Get-ChildItem -Recurse -File -ErrorAction SilentlyContinue |
  ForEach-Object { $h = (Get-FileHash $_.FullName -Algorithm MD5).Hash.ToLower()
    [pscustomobject]@{ Path = $_.FullName; MD5 = $h; Known = $md5 -contains $h; Signed = (Get-AuthenticodeSignature $_.FullName).Status; Written = $_.LastWriteTime } }
Get-ChildItem 'C:\ProgramData\Intel_Log' -Directory -ErrorAction SilentlyContinue | Select-Object FullName, CreationTime
```

2. Inventory MeshCentral Agents and services pointing at sideload hosts:

```powershell
# Author: Jarmi
Get-CimInstance Win32_Service | Where-Object { $_.PathName -match 'meshagent|MeshCentral|start\.exe|dtsapo4service|javaw\.exe|pythonw\.exe|zoomit\.exe' } |
  Select-Object Name, DisplayName, State, StartName, PathName
Get-ChildItem 'C:\Program Files\Mesh Agent','C:\Program Files (x86)\Mesh Agent' -Recurse -Include *.msh,*.db -ErrorAction SilentlyContinue |
  Select-String -Pattern '27\.102\.66\.162|agent\.ashx' -ErrorAction SilentlyContinue
```

3. Run `kql/k1` and `kql/k3` fleet-wide; any `HashHit` or `OddDir` row is a lead. Correlate the writing process: in ShadowCloud it was the MeshCentral Agent.
4. Scan memory of suspicious host processes with `yara/shadowcloud_graphdoor_gitdoor_strings.yar` (the payload is decrypted only in memory).

## Expected results

- Clean: no `config.ini` in System32 root, no `sbiedll.dll` or `python39.dll` in System32, no `dts\pc\apo4x\` folder with a Python runtime, MeshCentral only where IT approved it and pointing at an internal server.
- Compromised: the three-file staging pattern written by a MeshCentral Agent process, a service whose ImagePath is the host executable, and the Intel_Log GUID folder.

## False positives

- IT-managed MeshCentral deployments (verify the server URL in the `.msh` file).
- Vendor audio packages that ship under `System32\dts\` (compare against the driver package file list and signatures).

## Action on match

- Treat any unapproved MeshCentral Agent as a backdoor in its own right: isolate, collect the agent folder and `.msh` configuration, then remove.
- Collect host EXE, loader DLL and `config.ini` together (the loader is needed to decrypt the payload), plus memory of the running host process.
- Delete the service only after collection; hunt the same layout on every host the agent server could reach.

## Knowledge

Sideloading turns a signed binary into a loader; the tell is not the binary but its location and its neighbours. A signed `start.exe` from Sandboxie has no reason to live in System32 next to `SbieDll.dll` and an opaque `config.ini`.
