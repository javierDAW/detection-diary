# PEAK hunt H1 - non-browser processes talking to Microsoft Graph, SharePoint, GitHub API and Ably

> Limits: derived from vendor-published artifacts (Kaspersky GReAT, Operation ShadowCloud, 2026-11-17); no sample analysed; queries not run on real telemetry.

## Prepare

**Hypothesis.** If GraphDoor or GitDoor runs in the environment, then a process that is not a browser, an Office application, Teams, OneDrive or svchost (in ShadowCloud: the sideload hosts `javaw.exe`, `pythonw.exe`, `zoomit.exe`, `start.exe`, `dtsapo4service.exe`) resolves and connects to `login.microsoftonline.com`, `graph.microsoft.com`, `*.sharepoint.com`, `api.github.com`, `rest.ably.io` or `main.pusher.ably.net` on a regular schedule. GraphDoor obtains an app-only token (`POST /<tenant-id>/oauth2/v2.0/token`, `client_credentials`, scope `https://graph.microsoft.com/.default`) and PUTs files named `main.<code>.js.map` into a SharePoint drive; GitDoor polls GitHub issues/contents and Ably REST.

**ATT&CK.** T1102.002 (Web Service: Bidirectional Communication), T1071.001 (Web Protocols), T1090 (Proxy), T1574.002 (DLL Side-Loading).

**Data sources.** Defender XDR `DeviceNetworkEvents` (`kql/k2_non_browser_processes_to_graph_sharepoint_github_ably.kql`), Sysmon EID 22 / EID 3 (`sigma/03_sideload_host_process_connecting_to_cloud_c2_services.yml`), web proxy logs with process or user attribution, TLS SNI (`suricata/shadowcloud_graphdoor_gitdoor.rules` sid 9153004).

**Scope window.** 30 days, government and high-value server segments first.

## Execute

1. Run `kql/k2` and sort by `InfraHit`, `TenantHit`, `OddPath`, `SideloadHost`. Any row with `OddPath = true` (a `javaw.exe`, `pythonw.exe` or similar running from `C:\Windows\System32\` or `C:\ProgramData\`) is a priority.
2. Stack the remaining non-allowlisted processes by `InitiatingProcessSHA256` and folder; rare hashes on few devices are the interesting tail.
3. On candidate hosts, confirm the process is a service and inspect its loaded modules:

```powershell
# Author: Jarmi
Get-CimInstance Win32_Service | Where-Object { $_.PathName -match 'javaw\.exe|pythonw\.exe|zoomit\.exe|start\.exe|dtsapo4service\.exe' } |
  Select-Object Name, State, StartMode, StartName, PathName
Get-Process javaw, pythonw, zoomit, start, dtsapo4service -ErrorAction SilentlyContinue |
  ForEach-Object { $_.Modules | Where-Object { $_.ModuleName -match '^(jli|sbiedll|python39|winmm|libcef)\.dll$' } |
  Select-Object @{n='Proc';e={$_.FileName}}, ModuleName, FileName }
```

4. Check the beacon cadence of the candidate process (regular intervals to Graph/GitHub/Ably with small payloads suggest polling C2):

```kql
// Author: Jarmi
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where DeviceName == "<add_candidate_device>" and InitiatingProcessFileName =~ "<add_candidate_process>"
| where RemoteUrl has_any ("graph.microsoft.com", "sharepoint.com", "api.github.com", "rest.ably.io", "pusher.ably.net")
| summarize Connections = count() by bin(Timestamp, 1h), RemoteUrl
| order by Timestamp asc
```

5. Look for the named pipe `\\.\pipe\p<PID>` and the directory `C:\ProgramData\Intel_Log\<GUID>` on the same host (see H2).

## Expected results

- Clean: Graph/SharePoint/GitHub traffic only from browsers, Office, Teams, OneDrive, approved sync/backup agents and developer tools on developer workstations.
- Compromised: a sideload host running as a service from System32 or a DTS folder that polls Graph or GitHub, loads a loader DLL from its own folder, and owns a `p<PID>` pipe.

## False positives

- Java or Python enterprise applications that integrate with Microsoft 365 or GitHub (IDEs, CI agents, reporting tools).
- Sysinternals ZoomIt does not normally make network connections; any Graph/Ably traffic from it is suspicious.

## Action on match

- Isolate the host, capture memory before killing the process (the implant is decrypted only in memory), collect the sideload folder (host EXE, loader DLL, `config.ini`).
- Block the attacker SharePoint tenant / GitHub account / Ably app key at the proxy if identified; report the GitHub account and Ably app to the providers.
- Pivot to H2 and H3 on all hosts that share the hash or folder layout.

## Knowledge

Living-off-trusted-sites C2 defeats domain reputation: the network sees only Microsoft, GitHub and Ably. The durable discriminator is the pair (process identity, destination): an unsigned or out-of-place `javaw.exe` has no business holding a Graph token.
