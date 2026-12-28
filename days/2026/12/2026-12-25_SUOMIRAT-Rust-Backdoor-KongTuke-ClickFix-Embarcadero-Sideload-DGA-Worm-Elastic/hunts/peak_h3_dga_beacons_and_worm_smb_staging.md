# PEAK hunt H3 - Generated C2 domains and worm staging over SMB

> Limits: derived from Elastic Security Labs reporting (2026-12-18). The domain shape is inferred from the published names, not from the full word list of the algorithm, so shape matches are low confidence. The worm is operator-triggered and Elastic did not see it in telemetry. Queries were not run on real telemetry.

## Prepare

**Hypothesis.** An infected host looks up generated domains made of two short words and four digits under .com or .net. The seed changes every two days (time divided by 0x2A300 seconds), with two domains per window, and the implant tries the previous, current and next window. If the operator starts the worm task, the same host then probes TCP 445 on its neighbors, writes its files to `\\host\C$\Users\*\AppData\Roaming\Microsoft\Windows\Themes\` and places `ThemeCache.cmd` in a Startup folder.

**ATT&CK.** T1568.002 (Domain Generation Algorithms), T1071.001 (Web Protocols), T1573.002 (Asymmetric Cryptography), T1021.002 (SMB/Windows Admin Shares).

**Data sources.**
- Defender XDR DNS and network events (`kql/k1_suomirat_network_dns_and_delivery_domains.kql` and query 2 of `kql/k3`).
- Resolver logs, `sigma/05`, and Suricata sids 3185100001, 3185100002 and 3185100007.
- Windows Security events 5140 and 5145 on file servers and workstations, and `DeviceFileEvents` with SMB request fields.
- File shares that hold logon or administration scripts.

**Scope window.** The last 14 days for DNS shape, which covers about seven seed windows. Use 30 days for the published names and for SMB.

## Execute

**Method.**
1. Run `kql/k1`. A hit on a sinkholed name (`stattoken7426[.]com`, `corecrypt2705[.]net`, `basebyte4241[.]com`) still means that something on the host generated it.
2. Run query 2 of `kql/k3`. Start with hosts that contacted several matching names. A real infection should show new names as the two-day windows pass, and one initiating process for most of them.
3. Check the initiating process. `vclreg.exe` is conclusive. `msedge.exe` is possible in browser mode and needs the host checks in H2.
4. Look for one process that contacts many internal hosts on TCP 445. The probe should show the process that makes it, while normal file sharing shows the System process:

```kql
// Author: Jarmi
// Low confidence: user process with a fan-out on TCP 445; the threshold is a starting point, tune it to your network
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemotePort == 445 and RemoteIPType == "Private"
| where InitiatingProcessFileName !in~ ("System", "ntoskrnl.exe")
| summarize FirstSeen = min(Timestamp), Targets = dcount(RemoteIP), Sample = make_set(RemoteIP, 20)
    by DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath, bin(Timestamp, 1h)
| where Targets >= 20 or InitiatingProcessFileName =~ "vclreg.exe"
| order by Targets desc
```

5. Look for remote writes into Themes or Startup folders. This is the best signal for the worm, because few tools do it:

```kql
// Author: Jarmi
// Medium confidence: file written over SMB into a user Themes or Startup folder
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType in ("FileCreated", "FileModified", "FileRenamed") and RequestProtocol =~ "SMB"
| where FolderPath has @"\Microsoft\Windows\Themes" or FolderPath has @"\Start Menu\Programs\Startup"
| project Timestamp, DeviceName, FolderPath, FileName, SHA256, RequestSourceIP, RequestAccountName
| order by Timestamp asc
```

6. Search script shares for the marker pair `vclimg370` and `vclimg370-end`. The worm targets .bat, .cmd, .ps1, .vbs, .vbe, .js and .jse files under about 1 MB. Replace the share path:

```powershell
# Author: Jarmi
Get-ChildItem '\\<server>\<share>' -Recurse -File -Include *.bat, *.cmd, *.ps1, *.vbs, *.vbe, *.js, *.jse -ErrorAction SilentlyContinue |
    Where-Object { $_.Length -lt 2MB } |
    Select-String -SimpleMatch 'vclimg370' |
    Select-Object Path, LineNumber, Line
```

## Act

**Expected benign.**
- Many small businesses and marketing services use names that end in four digits. One such lookup means little.
- Vulnerability scanners, backup, inventory and software deployment tools that contact many hosts on TCP 445.
- Profile migration tools and roaming profiles that write into user Themes folders over SMB.

**Escalation.**
- Escalate on `vclreg.exe` as initiator, on a published domain, or on a published file name written over SMB.
- If a marker is found in a shared script, take the share offline or make it read-only first. Then list every host and account that ran the script since its last change.
- Reset the account that made the remote writes. It had access to C$, so treat it as a compromised administrator.
- Do not alert on the watchlist addresses in the malware (`62.3.53[.]87`, `146.70.139[.]165`, `86.106.87[.]134`, `91.190.100[.]45`, `89.106.83[.]100`, `82.102.16[.]46`) as SUOMIRAT C2. They belong to its Node.js monitor. Contact with one is at most a low-confidence lead for another infection.
- If you find no worm activity, record that as the expected result. It does not clear the hosts found in steps 1 to 3.

## Knowledge

A domain list for a two-day algorithm is out of date before most teams load it. The shape, the low prevalence and the rhythm of new names last longer. The same idea applies to the worm: names can change, but a remote write into a user Startup folder remains rare.
