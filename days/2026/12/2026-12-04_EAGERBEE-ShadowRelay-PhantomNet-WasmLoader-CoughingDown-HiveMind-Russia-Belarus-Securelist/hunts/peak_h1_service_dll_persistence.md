# PEAK hunt H1 - svchost service DLL persistence: EAGERBEE (Ntmssvc, Irmon), PhantomNet (ScNetSvc) and ShadowRelay (AppMgmt)

> Limits: derived from Kaspersky Securelist "From EAGERBEE to PhantomNet 2026" (2026-12-03). Kaspersky publishes DLL paths, service names, display names, the install commands seen in May 2026 and MD5 hashes only (no SHA256). The PhantomNet service DLL path, the ShadowRelay loader path and the EAGERBEE initial access vector are not published. Ntmssvc, Irmon and AppMgmt are also legitimate Windows service names on some builds. Commands not run on real hosts.

## Prepare

**Hypothesis.** If CoughingDown-linked operators (or a copycat) persisted EAGERBEE, PhantomNet or ShadowRelay on a host, its registry shows a `ServiceDll` under `HKLM\SYSTEM\CurrentControlSet\Services\<name>\Parameters` pointing to `C:\Windows\System32\zomnet.dll` (Ntmssvc, display name "Network Monitor Serial Service"), `imsman.dll` (Irmon) or `ntmsvers.dll`, or a service `ScNetSvc` ("Network Services Manager") in the `netsvcs` svchost group; and a service named AppMgmt that starts `C:\ProgramData\Taxcom\CryptoAxw.exe` with a 20-character hex argument.

**ATT&CK.** T1543.003 (Create or Modify System Process: Windows Service), T1112 (Modify Registry), T1569.002 (System Services: Service Execution), T1036.004 (Masquerade Task or Service), T1620 (Reflective Code Loading, HiveMind plugin in memory).

**Data sources.** Defender XDR `DeviceRegistryEvents`, `DeviceProcessEvents`, `DeviceImageLoadEvents` with `../kql/k1_services_dll_persistence_eagerbee_phantomnet.kql`; Sysmon EID 13 / EID 1 / EID 7 with Sigma `../sigma/01_eagerbee_service_dll_registry_known_paths.yml` and `../sigma/02_service_install_commands_ntmssvc_netsvcs.yml`; Security EID 4697 and System EID 7045 (service installed); live triage of the registry; YARA `../yara/eagerbee_shadowrelay_phantomnet_2026_strings.yar` on memory dumps.

**Scope window.** The report shows the install commands in May 2026 and an EAGERBEE sample from 2022. Search as far back as retention allows; prioritise hosts in Russia and Belarus, and hosts running ViPNet.

## Execute

1. Run `kql/k1` over 30 days; any device with two or more branches goes to the top of the list.
2. On each candidate host, enumerate svchost-hosted services and their DLLs:

```powershell
# Author: Jarmi
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' | ForEach-Object {
  $p = Join-Path $_.PSPath 'Parameters'
  $dll = (Get-ItemProperty -Path $p -Name ServiceDll -ErrorAction SilentlyContinue).ServiceDll
  if ($dll) { [pscustomobject]@{ Service = $_.PSChildName; ServiceDll = $dll;
     Display = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).DisplayName } }
} | Where-Object { $_.ServiceDll -match 'zomnet|imsman|ntmsvers' -or $_.Service -in 'Ntmssvc','Irmon','ScNetSvc','AppMgmt' } | Format-List
(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Svchost').netsvcs
```

3. Hash the DLLs and compare with the MD5 list in `../iocs.csv`; check signatures:

```powershell
# Author: Jarmi
'zomnet.dll','imsman.dll','ntmsvers.dll','tsvipsrv.dll' | ForEach-Object {
  $f = Join-Path $env:windir "System32\$_"
  if (Test-Path $f) { Get-FileHash $f -Algorithm MD5; Get-AuthenticodeSignature $f | Select-Object Path, Status, SignerCertificate }
}
Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045} -MaxEvents 500 |
  Where-Object { $_.Message -match 'Ntmssvc|Irmon|ScNetSvc|Network Monitor Serial Service|Network Services Manager' } |
  Format-List TimeCreated, Message
```

4. For a running `svchost.exe -k netsvcs -s Irmon` (HiveMind host process), dump memory before anything else (`procdump -ma <pid>` from a trusted toolkit) and scan the dump with the YARA file. Look in `%TEMP%` for `~ra*.tmp` (HiveMind raw disk reads) and for `%TEMP%\z` and `%PUBLIC%\u`.
5. For AppMgmt, check `ImagePath` / `ServiceDll` and whether `C:\ProgramData\Taxcom\CryptoAxw.exe` or the other ShadowRelay names (`SblUpdate64.exe`, `EventMD.exe`, `EventMg.exe`, `EventMt.exe`, `Conexant.exe`) exist.

## Expected results

- Benign: `ServiceDll` values point to Microsoft-signed DLLs; Ntmssvc / Irmon either absent or pointing to their legitimate system DLLs; no ScNetSvc; AppMgmt hosted by the legitimate Application Management DLL with no Taxcom child.
- Suspicious: any of `zomnet.dll`, `imsman.dll`, `ntmsvers.dll` as a ServiceDll; display name "Network Monitor Serial Service"; the description about portable music players; ScNetSvc in netsvcs; `sc failure ... actions= restart/0` on an unknown service.

## False positives

- Legitimate Windows builds that still ship Ntmssvc or Irmon (check the DLL path and Microsoft signature, not the name).
- Third-party software using a service called ScNetSvc (verify publisher and install record).

## Action on match

- Isolate the host; capture memory first (HiveMind and PhantomNet live in memory), then disk.
- Export the service key and Parameters subkey; hash and collect the DLL; collect System 7045 and Security 4697 events.
- Pivot with H2 (lateral movement from this host) and H3 (PhantomNet footprint); sweep the estate with `kql/k3`.
- Do not just delete the service: the operators held several implants at once (EAGERBEE, ShadowRelay, PhantomNet); remove all of them in one coordinated eradication.

## Knowledge

svchost service DLLs are a quiet persistence point: the process name is always svchost.exe, and a reused or deprecated Windows service name looks familiar. The durable check is the `ServiceDll` value and its signer, not the service name.
