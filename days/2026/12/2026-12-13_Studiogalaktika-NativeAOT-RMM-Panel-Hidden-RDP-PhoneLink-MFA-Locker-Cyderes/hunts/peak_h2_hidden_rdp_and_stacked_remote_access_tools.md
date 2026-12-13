# PEAK hunt H2 - Hidden RDP and stacked remote-access tools (studiogalaktika RMM malware)

> Limits: Cyderes (2026-12-09) lists the commands (hrdp_full, rdp_wrapper_update, fix_rdp_user, vnc_setup, anydesk_autoaccept, install_splashtop) but not the exact registry values or user names. The hunt uses standard Windows artefacts of those actions. Not run on real data.

## Prepare

**Hypothesis.** On infected workstations the operator turned on RDP, allowed concurrent sessions (patched `termsrv.dll` or RDP Wrapper), created or repaired a local RDP user, and installed one or more extra remote tools (TightVNC, AnyDesk with unattended access, Splashtop, RustDesk) within a short window.

**ATT&CK.** T1021.001, T1136.001, T1112, T1219.

**Data sources.** `../kql/k3_hidden_rdp_enablement_with_remote_tools.kql`, `../sigma/05_termsrv_patch_or_rdpwrap_ini_written.yml`, Security log 4720 / 4732 / 4624 type 10, TerminalServices-LocalSessionManager 21 / 25.

**Baseline.** Workstations where RDP is allowed by policy; the approved remote-support tool (normally one).

## Execute

1. Run `kql/k3`; review devices with three or more distinct signals in one day.
2. On each, list local users created in the window and their group membership (Remote Desktop Users, Administrators).
3. Check `termsrv.dll` signature and hash against a clean build of the same Windows version; look for `rdpwrap.ini` and the `RDPWrap` / `RDPWService` service.
4. Correlate RDP logons (4624 type 10) from unusual sources with times when the user was logged on interactively: concurrent sessions are the goal of the patch.

```powershell
# Author: Jarmi
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4720,4732; StartTime=(Get-Date).AddDays(-30)} |
  Select-Object TimeCreated, Id, @{n='Msg';e={$_.Message.Split("`n")[0]}}
Get-WinEvent -LogName 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' -MaxEvents 500 |
  Where-Object Id -in 21,25 | Select-Object TimeCreated, Id, Message
```

## Act with Knowledge

**Expected benign results.** Helpdesk enabling RDP for a support case; one approved remote tool.

**Escalation criteria.** A patched `termsrv.dll`, RDP Wrapper on a workstation, a new local admin or RDP user without a ticket, or two or more remote tools installed the same day. Treat as compromise and run H1.

**Output.** Hosts to reimage, accounts to remove, policy to block unapproved remote tools by publisher.
