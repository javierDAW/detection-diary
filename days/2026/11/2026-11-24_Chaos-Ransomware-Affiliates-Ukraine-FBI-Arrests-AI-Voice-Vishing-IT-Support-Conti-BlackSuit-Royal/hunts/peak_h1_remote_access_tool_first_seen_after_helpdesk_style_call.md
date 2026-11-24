# PEAK hunt H1 - first-seen TeamViewer / AnyDesk installs and user-initiated sessions after a helpdesk-style call

> Limits: derived from press and court-record reporting on the Chaos ransomware affiliate arrests (BleepingComputer 2026-11-18, Help Net Security 2026-11-19, LeMagIT court records via World Today Journal 2026-11-21); no sample, hash, domain or phone number was published; queries not run on real telemetry. Generic, low-confidence hunting logic.

## Prepare

**Hypothesis.** If the environment was targeted by the vishing crew described in the Chaos case, then an employee who received a call from someone posing as IT support (spoofed caller ID, possibly an AI-generated voice message) downloaded and ran TeamViewer or AnyDesk from a user-writable folder on a device that never ran it before, and an outbound remote session started within minutes while the caller kept the user on the phone.

**ATT&CK.** T1566.004 (Spearphishing Voice), T1219 (Remote Access Software), T1105 (Ingress Tool Transfer), T1204.002 (User Execution: Malicious File).

**Data sources.** Defender XDR `DeviceProcessEvents` + `DeviceNetworkEvents` (`kql/k1_first_seen_remote_access_tool_and_user_initiated_sessions.kql`), Sysmon EID 1 / EID 11 (`sigma/01_*`, `sigma/02_*`), DNS / TLS SNI (`suricata/chaos_affiliates_remote_access_tool_leads.rules` sids 9154001-9154004), telephony / UC call detail records (Teams Phone, PBX) and helpdesk ticket system.

**Scope window.** 30 days; 90-day baseline for "first seen". Prioritise finance, payroll and executive assistants.

## Execute

1. Run `kql/k1`. Rows with `UserWritable = true` and `MinutesToFirstConn` below 15 are priority.
2. For each row, pull call records for `AccountName` in the 60 minutes before `FirstSeen`: inbound external calls, calls from numbers that spoof the internal helpdesk number, or Teams external chats/calls.
3. Check whether a helpdesk ticket exists for that user at that time. No ticket + first-seen remote tool = escalate.
4. On the device, list remote access artifacts:

```powershell
# Author: Jarmi
Get-ChildItem -Path C:\Users\*\Downloads, C:\Users\*\Desktop, C:\Users\*\AppData\Local\Temp -Recurse -Include *TeamViewer*.exe, *AnyDesk*.exe -ErrorAction SilentlyContinue |
  Select-Object FullName, Length, CreationTime, @{n='SHA256';e={(Get-FileHash $_.FullName).Hash}}
Get-ChildItem "C:\ProgramData\AnyDesk", "$env:APPDATA\AnyDesk" -Filter *.trace -ErrorAction SilentlyContinue | Select-Object FullName, LastWriteTime
Get-ChildItem "C:\Program Files*\TeamViewer" -Filter *.log -ErrorAction SilentlyContinue | Select-Object FullName, LastWriteTime
```

5. Read the AnyDesk `ad.trace` / `ad_svc.trace` and TeamViewer `Connections_incoming.txt` / `TeamViewer*_Logfile.log` for the remote ID and the incoming connection timestamp; align with the call time.

## Expected results

- Clean: remote access tools only on sanctioned hosts, launched by IT accounts, each session tied to a ticket.
- Compromised: a first-seen portable client in Downloads, launched by a standard user minutes after an external call, followed by an incoming session and then new sign-ins or file access by that user.

## False positives

- Approved third-party vendors that ask users to run a portable client for support.
- Users installing personal remote access software (policy violation, not necessarily intrusion).

## Action on match

- Kill the remote session, isolate the device, disable and reset the user account and revoke sessions/tokens; do not let the user hang up and reboot first.
- Collect the remote access tool logs and the binary, record the remote ID, and block the tool by hash / publisher at the EDR or application control layer where not sanctioned.
- Pivot to H2 (same user, credential relay) and H3 (pre-encryption staging) for all devices the account touched.

## Knowledge

The technical payload here is a legitimate signed tool; the malicious part is the phone call. Detection needs a join between endpoint first-seen telemetry and a human-channel record (calls, tickets). Durable control: one sanctioned remote support tool, everything else blocked by application control, and a helpdesk that never initiates unsolicited remote sessions.
