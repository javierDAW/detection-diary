# PEAK hunt H3 - PhantomNet 2026 footprint (Public Libraries, ProgramData, ScNetSvc) and HelloNet tampering on ViPNet hosts

> Limits: derived from Kaspersky Securelist "From EAGERBEE to PhantomNet 2026" (2026-12-03). Kaspersky publishes file names and folders, encryption details (AES-256-CBC shellcode in data.dat, XOR key for SysConfig.dat, path string encoding), the C2 45.89.229.19:80 over WebSocket, and MD5 hashes only. The contents of clrver.exe are unknown. Kaspersky links the three implants to CoughingDown but explicitly does not extend that to the whole HelloNet campaign. Commands not run on real hosts.

## Prepare

**Hypothesis.** If PhantomNet 2026 is installed, `%PUBLIC%\Libraries` holds non-`.library-ms` files (`data.dat`, `mscoree.dll` = WasmLoader, `clrver.exe`, `mscoree.cab`, `*.ext` plugins, `auto.au3`, `AutoIt3.exe`, `cf_<8 hex>.dat`, `cache.dat`), `%ALLUSERSPROFILE%` holds `path`, `SysConfig.dat` and possibly `winpty-agent.exe`, service `ScNetSvc` runs in `svchost.exe -k netsvcs`, and the host talks to 45.89.229.19 on TCP 80. On ViPNet hosts, earlier HelloNet tooling may have left `wtsapi32.dll` in `VIPNet Update System`, `Rngsdkcfg.Exe` in `ViPNet CSP`, `C:\Windows\puh.exe` (adds ViPNet Application Control exclusions, for example for `autoit3.exe`), `C:\Windows\cursors\vmtools.exe`, `C:\Windows\InstallRU.cmd`, `C:\Windows\data.dat`, and the Typhoon Loader pair `C:\Windows\System32\tsvipsrv.dll` + `C:\Windows\Fonts\HOTTOWER.TTF`.

**ATT&CK.** T1543.003 (Windows Service), T1027 (Obfuscated Files or Information), T1620 (Reflective Code Loading), T1059.010 (AutoHotKey and AutoIT), T1574.001 (Hijack Execution Flow: DLL, side-loading of wtsapi32.dll), T1562.001 (Impair Defenses: Disable or Modify Tools, ViPNet exclusions), T1071.001 (Web Protocols, WebSocket), T1573.001 (Symmetric Cryptography), T1053.005 (Scheduled Task, TempExec_ one-time tasks).

**Data sources.** Defender XDR `DeviceFileEvents`, `DeviceNetworkEvents`, `DeviceProcessEvents` with `../kql/k3_hash_network_file_indicator_sweep.kql`; Sysmon EID 11 with Sigma `../sigma/04_phantomnet_public_libraries_file_drop.yml`; Suricata sids 902700004 and 902700005; YARA `../yara/eagerbee_shadowrelay_phantomnet_2026_strings.yar`; ViPNet Application Control configuration and logs.

**Scope window.** 2026 to today for PhantomNet 2026 (debug paths reference 2025 projects); HelloNet artefacts may be older, so use full retention.

## Execute

1. Run `kql/k3`; every `path` or `md5` hit is a candidate host.
2. Live check of the published folders:

```powershell
# Author: Jarmi
Get-ChildItem "$env:PUBLIC\Libraries" -Force | Where-Object { $_.Extension -ne '.library-ms' } |
  Select-Object FullName, Length, CreationTime, LastWriteTime
'path','SysConfig.dat','winpty-agent.exe' | ForEach-Object { Get-Item (Join-Path $env:ALLUSERSPROFILE $_) -Force -ErrorAction SilentlyContinue } |
  Select-Object FullName, Length, CreationTime
'C:\Windows\puh.exe','C:\Windows\cursors\vmtools.exe','C:\Windows\InstallRU.cmd','C:\Windows\data.dat',
'C:\Windows\System32\tsvipsrv.dll','C:\Windows\Fonts\HOTTOWER.TTF',
'C:\Program Files (x86)\InfoTeCS\VIPNet Update System\wtsapi32.dll','C:\Program Files (x86)\InfoTeCS\ViPNet CSP\Rngsdkcfg.Exe' |
  Where-Object { Test-Path $_ } | ForEach-Object { Get-FileHash $_ -Algorithm MD5 }
Get-Service ScNetSvc -ErrorAction SilentlyContinue | Format-List Name, DisplayName, Status, StartType
```

3. Network: confirm connections to 45.89.229.19:80 (`DeviceNetworkEvents`, proxy logs). WebSocket upgrades to that IP in proxy logs strengthen the match.
4. ViPNet Application Control: review the allow list for unexpected entries such as `autoit3.exe` or paths under `C:\Users\Public\Libraries`; `puh.exe` prints "Usage: %s [add|del] path [white|black]".
5. Scan `%PUBLIC%\Libraries`, `C:\Windows` (non-recursive) and memory of the ScNetSvc svchost with the YARA file. Look for ExplorerManager one-time tasks: Task Scheduler Operational events for task names starting with `TempExec_` that are deleted about 10 seconds after creation.

## Expected results

- Benign: `%PUBLIC%\Libraries` contains only `.library-ms` files (and `desktop.ini`); none of the ProgramData or Windows paths exist; no ScNetSvc; ViPNet exclusions match the documented baseline.
- Suspicious: any DLL, EXE, CAB, AU3, `.ext` or `cf_*.dat` in `%PUBLIC%\Libraries`; `SysConfig.dat` or `path` in ProgramData; `HOTTOWER.TTF` in Fonts next to `tsvipsrv.dll` in System32; ViPNet exclusions for AutoIt.

## False positives

- Software that legitimately writes to `%PUBLIC%\Libraries` (rare; check installer records).
- Legitimate AutoIt or winpty deployments (verify path, parent process and owner).

## Action on match

- Isolate the host; capture memory (WasmLoader decrypts and runs shellcode in memory) and the full `%PUBLIC%\Libraries` and ProgramData artefacts before cleanup; `data.dat` without the loader is not enough for analysis.
- Restore the ViPNet Application Control policy from a known-good baseline and review who changed it.
- Sweep for EAGERBEE and ShadowRelay (H1, H2): Kaspersky observed the families together on the same victims.

## Knowledge

Implants hide in folders defenders never open: `%PUBLIC%\Libraries` normally holds only `.library-ms` shortcuts, so anything else there is worth a look. On hosts protected by local security products (here ViPNet), check the product's own allow lists: attackers who can edit them do not need to disable the product.
