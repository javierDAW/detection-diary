# PEAK hunt H3 - Sliver beacon with 60 second interval and 30 second jitter, and VShell persistence

> Limits: the interval (60 seconds), the jitter (30 seconds), port 443 and the Run value `MgsRegRoot` come from Volexity reporting (2026-12-10). The gap range below is derived arithmetic, not an observed capture. The command stored in the Run value is not in the material used here. IP addresses can be reassigned, and `13.215.177[.]53` has no published port. Queries were not run on real telemetry.

## Prepare

**Hypothesis.** A device that ran HEADACHE contacts one rare destination on port 443 about once per minute, from a process that has no reason to do so. A device hit by the July 2026 web compromise instead holds a Run value that starts VShell at logon and connects to a high port.

**ATT&CK.** T1071.001 (Web Protocols), T1105 (Ingress Tool Transfer), T1547.001 (Registry Run Keys / Startup Folder), T1189 (Drive-by Compromise).

**Data sources.**
- Firewall, proxy or NetFlow logs. These are the best source, because endpoint sensors may group or drop repeated connections.
- Defender XDR `DeviceNetworkEvents`, `DeviceRegistryEvents` (`kql/k1_stormbamboo_network_and_dns_contacts.kql`, `kql/k3_stormbamboo_endpoint_archives_runkey_sideload.kql`).
- Sysmon EID 3, 13 and 22 for `sigma/01` and `sigma/03`.
- Suricata sids 3185000001 to 3185000008. Sids 3185000003 to 3185000005 need cleartext or decrypted HTTP.

**Timing model.** If the jitter is a random addition of 0 to 30 seconds, gaps fall between 60 and 90 seconds with a mean near 75. If it is read as plus or minus 30 seconds, gaps fall between 30 and 90 seconds with a mean near 60. The query accepts both. One check-in can open several connections, so gaps of 10 seconds or less are dropped.

## Execute

**Method.**
1. Run `kql/k1`. Handle `c2_domain`, then `ip_and_port`, then `fake_site`. Rows for compromised sites are context only.
2. Search for the rhythm without names. Keep rare destinations:

```kql
// Author: Jarmi
// Beacon search: port 443, rare destination, median gap 50 to 95 seconds
let events = DeviceNetworkEvents
    | where Timestamp > ago(3d) and RemotePort == 443 and RemoteIPType == "Public"
    | where ActionType in ("ConnectionSuccess", "ConnectionAttempt", "ConnectionFailed")
    | project Timestamp, DeviceId, DeviceName, RemoteIP, RemoteUrl, Proc = InitiatingProcessFileName, ProcPath = InitiatingProcessFolderPath;
let rare = events | summarize Devices = dcount(DeviceId) by RemoteIP | where Devices <= 3 | project RemoteIP;
events
| join kind=inner rare on RemoteIP
| sort by DeviceId asc, RemoteIP asc, ProcPath asc, Timestamp asc
| extend SameFlow = DeviceId == prev(DeviceId) and RemoteIP == prev(RemoteIP) and ProcPath == prev(ProcPath)
| extend Gap = iff(SameFlow, datetime_diff("second", Timestamp, prev(Timestamp)), long(null))
| where Gap > 10
| summarize Polls = count(), P10 = percentile(Gap, 10), P50 = percentile(Gap, 50), P90 = percentile(Gap, 90), Urls = make_set(RemoteUrl, 5)
    by DeviceName, RemoteIP, Proc, ProcPath
| where Polls >= 60 and P50 between (50 .. 95) and P10 >= 25 and P90 <= 110
| order by Polls desc
```

3. If the endpoint data is thin, run the same gap calculation on firewall or proxy logs for each internal source and external destination.
4. Read the Run keys of every user, including users who are logged off. Loaded hives are enough for a first pass:

```powershell
# Author: Jarmi
# Run as administrator. Covers loaded user hives only; load NTUSER.DAT files for the others
Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | ForEach-Object {
  $run = "Registry::$($_.Name)\Software\Microsoft\Windows\CurrentVersion\Run"
  $value = (Get-ItemProperty -Path $run -ErrorAction SilentlyContinue).MgsRegRoot
  if ($value) { [pscustomobject]@{ Hive = $_.Name; MgsRegRoot = $value } }
}
```

5. Search for Run values that start a binary in a user folder, in case the operator changed the name:

```kql
// Author: Jarmi
// Low confidence: new Run value that points to a user-writable folder, rare across the fleet
DeviceRegistryEvents
| where Timestamp > ago(30d) and ActionType == "RegistryValueSet"
| where RegistryKey endswith @"\Software\Microsoft\Windows\CurrentVersion\Run"
| where RegistryValueData matches regex @"(?i)\\(AppData|Downloads|Temp|Users\\Public|ProgramData)\\"
| summarize Devices = dcount(DeviceName), FirstSeen = min(Timestamp), DeviceNames = make_set(DeviceName, 5), Data = make_set(RegistryValueData, 5)
    by RegistryValueName
| where Devices <= 3
| order by FirstSeen desc
```

6. For each beacon lead, map the process to its start time and parent, and compare with the archive activity from H2.

## Act

**Expected benign.**
- Chat, monitoring, telemetry and remote support agents that poll every minute; they normally use well-known destinations and signed binaries in `Program Files`.
- Browser tabs that refresh a page on a timer.
- Updaters of per-user applications in `AppData` (step 5).
- Security staff who open the published indicators.

**Escalation.**
- A connection to a C2 name, or to `92.38.178[.]53` on port 65532 or `38.180.190[.]94` on port 55662: isolate the device, capture memory and run H2 on it.
- A `MgsRegRoot` value: keep the value data and the file it points to, then isolate. Do not delete the value before collection.
- A steady one minute beacon from a process in a user folder: treat as suspected compromise even if the destination is unknown.
- An IP-only match: keep as a lead until a port, process, file or name supports it.
- On a confirmed implant, reset the credentials and sessions of the user from a clean device, and check the mailbox for misuse as a new lure sender.

## Knowledge

Interval and jitter shape the gap distribution, so test percentiles and not a single fixed value. In this case one name serves both delivery and C2, which means one blocked name breaks both steps, but also that a single DNS hit cannot tell you which step the device reached. Memory and process evidence must answer that.
