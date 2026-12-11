# PEAK hunt H3 - Fake "Software Update" osascript password prompt, dscl validation, and TCC prompts for a process in Application Support/com.apple.updateservice

> Limits: derived from Jamf Threat Labs (2026-12-07). Jamf documents the fake "Software Update" password dialog built with osascript, validation through `/usr/bin/dscl` (stops after 3 failures), fake Ledger Live / Trezor Suite seed prompts, the `tcc_proxy` that uses osascript so Finder copies protected files, the System Settings panes opened (`Privacy_AllFiles`, `ScreenCapture`, `Accessibility`, `ListenEvent`), `security dump-keychain`, the `klh` keylogger helper (output `~/Library/Updates/.kls`, lock `~/Library/Updates/.klh.lock`) and staging in `~/Library/Updates` archived with `/usr/bin/zip`. Verbatim AppleScript and command lines are NOT published; queries use generic patterns.

## Prepare

**Hypothesis.** If LawfulRAT is active, within minutes of first launch the user will see a "Software Update" password dialog that is not from `softwareupdated`, followed by `dscl . -authonly`-style checks spawned from osascript or the agent, then System Settings opening on privacy panes so the user grants Full Disk Access, Screen Recording, Accessibility and Input Monitoring to a binary named `core` (or `klh`) under `~/Library/Application Support/com.apple.updateservice/` or the app bundle.

**ATT&CK.** T1056.002 (GUI Input Capture), T1059.002 (AppleScript), T1555.001 (Keychain), T1056.001 (Keylogging), T1113 (Screen Capture), T1115 (Clipboard Data), T1074.001 (Local Data Staging), T1560.001 (Archive via Utility).

**Data sources.** MDE for macOS `DeviceProcessEvents` + `DeviceFileEvents` (KQL `../kql/k3_fake_software_update_prompt_dscl_tcc_and_collection.kql`), Sigma `../sigma/04_dscl_authonly_password_validation_after_osascript_fake_dialog.yml`, macOS unified log (`tccd`), TCC databases, MDM PPPC reports.

**Scope window.** 2026-09-01 to today.

## Execute

1. Run KQL k3; prioritise devices with two or more behaviours inside one hour (password dialog + dscl + TCC pane + keychain dump).
2. Review TCC grants for unexpected clients (requires Full Disk Access for the collector):

```bash
# Author: Jarmi
sqlite3 ~/Library/Application\ Support/com.apple.TCC/TCC.db \
  "select service, client, auth_value, datetime(last_modified,'unixepoch') from access where client like '%updateservice%' or client like '%tradingview%' or client like '%klh%';"
sudo sqlite3 /Library/Application\ Support/com.apple.TCC/TCC.db \
  "select service, client, auth_value, datetime(last_modified,'unixepoch') from access where service in ('kTCCServiceScreenCapture','kTCCServiceListenEvent','kTCCServiceAccessibility','kTCCServiceSystemPolicyAllFiles');"
```

3. Pull TCC prompts and decisions from the unified log for the window around first execution:

```bash
# Author: Jarmi
log show --style syslog --start '2026-11-26 00:00:00' \
  --predicate 'subsystem == "com.apple.TCC" AND (eventMessage CONTAINS "updateservice" OR eventMessage CONTAINS "klh" OR eventMessage CONTAINS "SystemInstall")' | head -200
log show --style syslog --start '2026-11-26 00:00:00' --predicate 'process == "osascript" OR process == "dscl"' | head -200
```

4. Look for keylogger and staging artefacts: `ls -la ~/Library/Updates/` (`.kls`, `.klh.lock`, zip archives). Hash `klh` if present (Jamf sha256 `071b74b0b46000f898d7073d87389c9c076c561c689b4bc8aebd742c16993e43`, signing id `klh-1e78a0eae39e7390`).
5. Interview the user: did they see a "Software Update" password box outside System Settings, or a Ledger Live / Trezor Suite recovery-phrase prompt?

## Expected results

- Benign: password prompts come from `SecurityAgent` / `softwareupdated`; dscl `-authonly` only from MDM or known admin scripts; TCC grants only for signed apps with a Team ID.
- Suspicious: osascript password dialog titled "Software Update"; repeated `dscl` checks (up to three) from osascript or the agent; Screen Recording / Input Monitoring / Accessibility / Full Disk Access granted to an ad-hoc signed binary in Application Support; `~/Library/Updates/.kls`.

## False positives

- MDM onboarding scripts (FileVault deferral, local account rename) that prompt with osascript and validate with dscl.
- Legitimate apps requesting Screen Recording (conferencing, screenshot tools) - verify signature and Team ID.

## Action on match

- Assume the login password, keychain, browser credentials, password-manager vaults, wallet seeds, messaging sessions (Telegram, Signal, Discord), Apple Notes and `~/Library/Messages/chat.db` are compromised. Rotate the macOS password from a clean device, move crypto funds to a new seed, revoke messaging sessions.
- Reset TCC for the offending client (`tccutil reset All <bundle_id>`) only after evidence collection, then follow H1 removal order.

## Knowledge

TCC is a consent system, not a sandbox: a convincing prompt turns the user into the privilege-escalation primitive. A password dialog from osascript is never how macOS asks for credentials, and that is a teachable, detectable moment.
