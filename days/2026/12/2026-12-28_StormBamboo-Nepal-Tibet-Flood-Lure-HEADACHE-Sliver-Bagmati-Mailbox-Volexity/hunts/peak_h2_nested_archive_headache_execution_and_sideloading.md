# PEAK hunt H2 - Nested archive, HEADACHE execution and DLL sideloading with trusted binaries

> Limits: derived from Volexity reporting (2026-12-10). The file names inside the nested ZIP, the HEADACHE file name and its hashes are not in the material used here, so the nested archive search is low confidence. That the nesting avoids Mark of the Web is a suspicion of the vendor, not a proven fact. HEADACHE is probably shared by several Chinese operators (medium confidence), so a HEADACHE finding alone does not prove StormBamboo. Queries were not run on real telemetry.

## Prepare

**Hypothesis.** A user opened a downloaded tar.gz with Windows Explorer and then the ZIP inside it, or clicked the object in a Word resume that extracts `Application Form.zip`. The extracted files may carry no Mark of the Web. A DLL-based loader then runs in a user folder. In the related July 2026 chains, a genuine signed binary in a user folder loads a malicious `mpclient.dll` or `libcef.dll` beside it.

**ATT&CK.** T1204.002 (Malicious File), T1027 (Obfuscated Files or Information), T1553.005 (Mark-of-the-Web Bypass), T1574.002 (DLL Side-Loading), T1036 (Masquerading), T1105 (Ingress Tool Transfer).

**Data sources.**
- Defender XDR `DeviceFileEvents`, `DeviceProcessEvents`, `DeviceImageLoadEvents` (`kql/k3_stormbamboo_endpoint_archives_runkey_sideload.kql`).
- Sysmon EID 1 (process), 7 (image load), 11 (file created) and 15 (`Zone.Identifier` stream) for `sigma/02` and `sigma/04`.
- NTFS `$MFT` and `$UsnJrnl` for files that were deleted after execution.

**Scope window.** 2026-03-26 to today, as far as retention allows. Start with devices from H1.

## Execute

**Method.**
1. Run `kql/k3`. Review Priority 1 first; a device with two or more signals goes to the top.
2. Search for the archive-in-archive sequence without names:

```kql
// Author: Jarmi
// Low confidence: a tar.gz is written, then a ZIP appears on the same device within 15 minutes, written by Explorer or an archive tool
let window = 15m;
let outer = DeviceFileEvents
    | where Timestamp > ago(30d) and ActionType in ("FileCreated", "FileRenamed")
    | where FileName endswith ".tar.gz" or FileName endswith ".tgz"
    | project OuterTime = Timestamp, DeviceId, OuterFile = FolderPath, OuterOrigin = FileOriginUrl;
let inner = DeviceFileEvents
    | where Timestamp > ago(30d) and ActionType == "FileCreated" and FileName endswith ".zip"
    | where InitiatingProcessFileName in~ ("explorer.exe", "tar.exe", "7zFM.exe", "7zG.exe", "WinRAR.exe")
    | project InnerTime = Timestamp, DeviceId, DeviceName, InnerFile = FolderPath, Tool = InitiatingProcessFileName, Account = InitiatingProcessAccountName;
outer
| join kind=inner inner on DeviceId
| where InnerTime between (OuterTime .. (OuterTime + window))
| project OuterTime, InnerTime, DeviceName, Account, OuterFile, OuterOrigin, InnerFile, Tool
| order by OuterTime desc
```

3. For each lead, list every EXE and DLL written or loaded from the same folder tree in the next 30 minutes, and every outbound connection of those processes.
4. Search for the second reported pair: a signed NVIDIA binary that loads `libcef.dll` outside its normal install folder:

```kql
// Author: Jarmi
// Medium confidence: genuine NVIDIA software also ships libcef.dll, normally below Program Files
DeviceImageLoadEvents
| where Timestamp > ago(30d) and FileName =~ "libcef.dll"
| where InitiatingProcessVersionInfoCompanyName contains "NVIDIA"
| where not(FolderPath matches regex @"(?i)^[a-z]:\\(Program Files( \(x86\))?|Windows)\\")
| project Timestamp, DeviceName, FolderPath, SHA256, InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

5. On the device, check the Mark of the Web and the signature of files in the lead folder without running them:

```powershell
# Author: Jarmi
# Set $folder to the folder from the lead
$folder = 'C:\Users\<user>\Downloads'
Get-ChildItem -LiteralPath $folder -Recurse -File -Include *.exe,*.dll,*.zip,*.gz,*.rar -ErrorAction SilentlyContinue | ForEach-Object {
  $zone = Get-Content -LiteralPath $_.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue
  [pscustomobject]@{
    Path      = $_.FullName
    HasMotW   = [bool]$zone
    Signature = (Get-AuthenticodeSignature -LiteralPath $_.FullName).Status
    SHA256    = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
  }
} | Format-Table -AutoSize -Wrap
```

6. Compare the collected hashes with the vendor list from `github.com/volexity/threat-intel`.

## Act

**Expected benign.**
- Developers and Linux administrators who unpack source packages in tar.gz format.
- Portable applications that bring their own `libcef.dll`.
- Files without Mark of the Web from network shares, USB media or tools that do not pass the mark on.
- Defender platform packages unpacked for imaging or testing.

**Escalation.**
- Escalate at once if `MpDlpService.exe` (by name or by original file name) runs outside the Defender folders with `mpclient.dll` beside it.
- Escalate if the nested archive is followed by a DLL load from a user folder and an outbound connection on port 443.
- Capture memory before a restart: Sliver runs in memory only and the Donut shellcode may never reach the disk.
- Collect the outer archive, the inner archive and the extracted folder, then isolate the device and continue with H3.

## Knowledge

A valid signature on the EXE says nothing about the DLL beside it. Test the pair: is this binary in its normal folder, and is the DLL signed by the same vendor? Mark of the Web depends on every tool in the chain passing it on, so a missing mark on a file inside a downloaded archive is itself a clue.
