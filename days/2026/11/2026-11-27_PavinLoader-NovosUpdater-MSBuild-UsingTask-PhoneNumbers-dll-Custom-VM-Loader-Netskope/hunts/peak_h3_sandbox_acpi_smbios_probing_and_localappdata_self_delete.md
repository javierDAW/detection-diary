# PEAK hunt H3 - sandbox / ACPI-SMBIOS probing from MSBuild and self-deleting drop folder in %LocalAppData%

> Limits: derived from Netskope Threat Labs "Inside PavinLoader's New Chain" (2026-11-19); the stage 2 gatekeeper (`Pegasus.Common` 4.1.0.0, SHA256 5b8ade10e284d1f0da7dab2b77059c9ef1bc2b0d8608566e9b21e52f4ea3fe1a) behavior is described, not the exact API calls or registry paths it reads; no persistence was observed and the final payload was not identified. Telemetry coverage for WMI / registry reads varies by EDR. Queries not run on real telemetry.

## Prepare

**Hypothesis.** If the PavinLoader stage 2 ran, then the MSBuild-origin process scored the host for virtualization (SMBIOS / ACPI tables, ACPI device tree including AWS IDs AMZN0000, AMZN0030, AMZNC10C, HID services, monitor EDID), always emitted a JSON beacon, and the build-derived folder under %LocalAppData% that held the renamed MSBuild, the .csproj and the side DLL was deleted shortly after execution.

**ATT&CK.** T1497.001 (Virtualization/Sandbox Evasion: System Checks), T1620 (Reflective Code Loading), T1027 (Obfuscated Files or Information), T1140 (Deobfuscate/Decode Files or Information).

**Data sources.** Defender XDR `DeviceFileEvents` (`kql/k3_localappdata_drop_and_folder_self_delete.kql`), `DeviceEvents` and `DeviceRegistryEvents` where the EDR records WMI / registry reads, Sysmon EID 11 / EID 23 / EID 26 (file create / delete), ETW Microsoft-Windows-WMI-Activity, memory images.

**Scope window.** 14 days of file events; memory and live response only on hosts that already matched H1 or H2.

## Execute

1. Run `kql/k3`. Rows with `SelfDeleted = true` where the folder held an .exe, a .csproj and a .dll are high priority; `KnownHash` or `IocNames` are confirmed hits.
2. On H1 / H2 hosts, look for hardware-fingerprint reads from the MSBuild-origin process: WMI queries for BIOS / baseboard / monitor classes, enumeration of ACPI or HID device instances, or reads under the device enumeration registry tree. Record what your EDR actually captures; the vendor did not publish the exact queries.
3. Search for the AWS ACPI identifiers in memory or in strings of recovered stage 2 artefacts.

```powershell
# Author: Jarmi
# Live response on a suspect host: is the build-derived folder still there, and what did the installer leave behind?
Get-ChildItem "$env:LOCALAPPDATA" -Directory |
  Where-Object { (Get-ChildItem $_.FullName -File -ErrorAction SilentlyContinue | Where-Object Extension -in '.csproj','.dll','.exe').Count -ge 3 } |
  Select-Object FullName, CreationTime, LastWriteTime
```

```bash
# Author: Jarmi
# On a memory image of the MSBuild process
strings -a -el msbuild_pid.dmp | grep -E 'AMZN0000|AMZN0030|AMZNC10C|Pegasus\.Common'
strings -a msbuild_pid.dmp | grep -E 'AMZN0000|AMZN0030|AMZNC10C|Pegasus\.Common|client_id|subreason'
```

4. Correlate the deletion time with the last network event of the process (H2); a beacon followed by folder removal fits the reported no-persistence design.

## Expected results

- Clean: folders under %LocalAppData% containing .csproj + .dll + .exe belong to known applications and persist.
- Suspicious: a short-lived random-named folder with the trio, created by an installer and gone within the window, on a host where MSBuild also reached a DoH resolver or a .blog domain.

## False positives

- Installers and updaters that unpack to a temporary folder under AppData\Local and clean up (rarely with a .csproj).
- Hardware inventory and asset management agents reading SMBIOS / EDID (they do not run inside MSBuild).

## Action on match

- Treat the host as compromised even without persistence: the loader is a delivery stage and the final payload is unknown.
- Recover the beacon JSON from memory or proxy logs; `env` and `category` show whether the gatekeeper released the payload.
- Hunt the same installer name and hash estate-wide and block it; pivot to H1 and H2.

## Knowledge

A loader with no persistence and a self-deleting folder leaves mostly transient evidence: file create / delete pairs, network events and memory. Short retention or missing file-delete telemetry is the real coverage gap. Hardware-scoring gatekeepers mean sandboxes often see a clean exit; a beacon that always fires is the defender's chance to learn what the loader decided.
