# PEAK hunt H1 - ClickFix paste-and-run from a fake meeting or booking page (macOS Terminal and Windows Run box)

> Limits: derived from Iru reporting (Cristian Molina, 2026-12-18) and coverage by The Hacker News, CyberScoop and Cyber Security News. The exact pasted command is NOT published, so the generic parts of this hunt are low-medium confidence. No confirmed victims as of 2026-12-14. The Iranian state link is moderate confidence and no named group is published. Queries were not run on real telemetry.

## Prepare

**Hypothesis.** A user who works on policy, comments for the press or advises such people opened a fake Atlantic Council or CBS News page, met a fake Cloudflare verification box, and pasted a command into Terminal (macOS) or the Run box (Windows). Endpoint telemetry then shows an interactive shell that downloads or copies a file and runs it within minutes.

**ATT&CK.** T1204.004 (Malicious Copy and Paste), T1059.004 (Unix Shell), T1059.001 (PowerShell).

**Data sources.**
- Defender XDR `DeviceProcessEvents` for both platforms (`kql/k3_randapp_clickfix_paste_and_run_macos_windows.kql`).
- Windows process creation (Sysmon EID 1 or Security 4688 with command line) for `sigma/04`.
- PowerShell script block log (EID 4104) and the per-user `RunMRU` registry key.
- macOS shell history, browser history, and DNS or proxy logs for the lure domains (H3).

**Scope window.** 2026-07-05 (first recorded delivery) to today, as far as retention allows. Start with users in policy, research, press and executive roles.

## Execute

**Method.**
1. Run `kql/k3`. Review in this order: `macos_named_artifact` and `windows_stager_name`, then `macos_download_then_run` and `windows_browser_storage_path`, then `windows_copy_to_profile`.
2. For each lead, list the browser visits in the 15 minutes before the shell started. Look for a meeting, booking or guest form page with a verification step.
3. On a Windows lead, read what the user typed in the Run box and look for the stager output text:

```powershell
# Author: Jarmi
# Run in the affected user's session, or load that user's NTUSER.DAT first
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU'
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104} |
  Where-Object { $_.Message -match 'file2\.t\b|Verifying\.\.\.|umpdc\.dll|comdll\.dll' } |
  Select-Object TimeCreated, UserId, Message
```

4. On a macOS lead, check the download path and the shell history without running anything:

```bash
# Author: Jarmi
# ~/app is a generic name: compare the hash with iocs.csv before drawing a conclusion
for h in /Users/*; do
  [ -f "$h/app" ] && ls -lT "$h/app" && shasum -a 256 "$h/app" && file "$h/app"
  grep -nE 'curl|wget|RandApp|/app' "$h/.zsh_history" "$h/.bash_history" 2>/dev/null
done
```

5. If one user has a lead on one platform, check that user's other computers too. The portal served both platforms.

## Act

**Expected benign.**
- Developers and administrators who install tools with `curl` from Terminal.
- Desktop shortcuts and help desk scripts, which also have `explorer.exe` as parent.
- Browser profile backup or migration scripts.

**Escalation.**
- Escalate at once if a published hash, the name `file2.t`, or any `updatecheckerApp` path appears.
- Escalate if a shell download or copy follows a visit to a lure domain, even when no file remains.
- Isolate the device, keep the browser profile (Windows payloads were kept in browser private storage), and continue with H2.
- If the user visited a lure page but no command ran, record the exposure, warn the user and block the domains.

## Knowledge

A real web verification never needs a command pasted into a shell. Treat any meeting or booking page that asks for this as malicious, and confirm the invitation through a contact you already know. Because the user starts the shell, the process parent looks normal; the sequence of page visit, shell and new file is the signal.
