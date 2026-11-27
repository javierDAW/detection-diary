# PEAK hunt H1 - renamed MSBuild running a .csproj with an inline UsingTask from a user-writable directory

> Limits: derived from Netskope Threat Labs "Inside PavinLoader's New Chain" (2026-11-19) with earlier context from derp.ca (2026-03) and Malwarebytes (2026-08); file names, command line, project structure and hashes are public; queries not run on real telemetry. File names rotate between builds, so the hunt keys on structure, not names.

## Prepare

**Hypothesis.** If PavinLoader (or another loader reusing the same chain) ran in the estate, then a Microsoft-signed MSBuild 4.8 binary with a non-MSBuild file name (NovosUpdater.exe in the analysed build) executed `/nologo <file>.csproj /nodereuse:false` from a folder under %LocalAppData%, and the project declared a UsingTask that loaded a local DLL (PhoneNumbers.dll, or Rebus.dll in the Dropbox FileController variant) into the MSBuild process.

**ATT&CK.** T1127.001 (Trusted Developer Utilities Proxy Execution: MSBuild), T1204.004 (User Execution), T1620 (Reflective Code Loading).

**Data sources.** Defender XDR `DeviceProcessEvents` + `DeviceImageLoadEvents` (`kql/k1_renamed_msbuild_csproj_user_writable_dir.kql`), Sysmon EID 1 / EID 11 (`sigma/01_renamed_msbuild_executing_csproj_from_user_writable_dir.yml`, `sigma/02_pavinloader_csproj_dll_drop_in_localappdata.yml`), file content scanning (`yara/pavinloader_generic.yar`).

**Scope window.** 30 days of process telemetry; all non-developer endpoints first, developer and CI hosts as a separate, suppressed pass.

## Execute

1. Run `kql/k1`. Every row where `Renamed = true` and the image sits under AppData, Temp or Users\Public is a lead; `KnownPhoneNumbersDll = true` is a confirmed hit.
2. Baseline: list every MSBuild image by `ProcessVersionInfoOriginalFileName` and `FileName` across the estate; anything other than `MSBuild.exe` under `C:\Windows\Microsoft.NET\` or a Visual Studio / Build Tools path deserves a look.
3. For each lead, collect the project file and the DLLs in the same folder, then scan them.

```powershell
# Author: Jarmi
$dir = "$env:LOCALAPPDATA"
Get-ChildItem $dir -Recurse -Filter *.csproj -ErrorAction SilentlyContinue |
  Where-Object { Select-String -Path $_.FullName -Pattern '<UsingTask' -Quiet } |
  ForEach-Object {
    $x = [xml](Get-Content $_.FullName)
    $x.Project.UsingTask | Select-Object @{n='Project';e={$_.OwnerDocument.BaseURI}}, TaskName, AssemblyFile
  }
```

```bash
# Author: Jarmi
yara -r -s yara/pavinloader_generic.yar /mnt/triage/Users/*/AppData/Local/
```

4. Check the parent: an Inno Setup installer ("NVMe Driver Helper Setup", fake Samsung branding, SHA256 1c085b021de27fa330804e5add96e38db0dbe8c6c0f40cebc53f9cb196bddaa5) or an unpacked Dropbox archive (FileController.zip) as parent fits the reported chain.
5. Pivot to H2 for network behavior of the same process and to H3 for sandbox probing and folder self-delete.

## Expected results

- Clean: MSBuild only runs as `MSBuild.exe` from framework or Visual Studio paths, launched by IDEs, dotnet or CI agents.
- Suspicious: a renamed, signed MSBuild under %LocalAppData%\<random folder>\ started by an installer, with a sibling .csproj whose UsingTask points at a DLL in the same folder.

## False positives

- Portable build environments or game modding tools that ship their own MSBuild copy inside the user profile.
- Developers running sample projects from Downloads or Temp.

## Action on match

- Isolate the host; acquire the project file, the side DLL and a memory image of the MSBuild process before it exits (stage 2 `Pegasus.Common` 4.1.0.0 is loaded reflectively and never touches disk).
- Block the side DLL hash and the renamed image path via WDAC / ASR; add the parent installer hash to the blocklist.
- Pivot to H2 and H3 on the same host and account.

## Knowledge

Signed-binary proxy execution survives renaming: `OriginalFileName` in the PE version resource does not change when the file is renamed, so it is the anchor. An inline UsingTask is a documented MSBuild feature that executes arbitrary .NET code inside a Microsoft-signed process; there is rarely a reason for an end-user endpoint to run one from AppData.
