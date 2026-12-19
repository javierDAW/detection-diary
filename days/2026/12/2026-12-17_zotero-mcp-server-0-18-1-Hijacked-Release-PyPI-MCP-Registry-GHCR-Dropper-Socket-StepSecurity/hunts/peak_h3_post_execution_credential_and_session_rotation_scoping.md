# PEAK hunt H3 - post-execution scoping: browser credentials, sessions, clipboard crypto and macOS AppleScript reach after the zotero-mcp dropper ran

> Limits: derived from Socket and StepSecurity (2026-12). Published intended Windows capabilities: clipboard crypto-address swap, browser file theft (`cookies.sqlite`, `logins.json`, `key4.db`), screenshots, configured downloads, C2 `https://x132v.com/`. Socket observed the Windows loader exiting with status 1 on x64 Windows 7/10/11 (DLL stomping capacity check fails) and all macOS C2 probes failing, with no credential theft or persistence observed. That is not proof for all victims: the macOS stage pipes any HTTP 200 response to `osascript`, and what the C2 serves is not published. Queries not run on a real tenant.

## Prepare

**Hypothesis.** If the dropper ran on a host (H1 marker present) and its payload reached the C2 (DNS / TLS to `x132v.com` or `adoptionsanjose.com`, `/tmp/.httpcode` containing 200, or an `osascript` child of `MyApp`), then the attacker may have read browser credential stores, swapped clipboard cryptocurrency addresses, taken screenshots or run arbitrary AppleScript as the user, and every secret reachable from that profile must be considered exposed.

**ATT&CK.** T1555.003 (Credentials from Web Browsers), T1115 (Clipboard Data), T1113 (Screen Capture), T1059.002 (AppleScript), T1071.001 (Web Protocols), T1105 (Ingress Tool Transfer).

**Data sources.** `DeviceFileEvents` (reads of browser profile files where audited), `DeviceNetworkEvents`, DNS and proxy logs, Suricata alerts (`../suricata/zotero_mcp_server_0_18_1_payload_c2.rules`), identity provider sign-in logs for the affected users, wallet / payment transaction records, the H1 host list.

**Scope window.** From the first marker / C2 timestamp per host to today.

## Execute

1. Split H1 hosts into tiers: (a) marker only (dropper ran, no network evidence), (b) DNS / TLS to the C2 domains, (c) `/tmp/.httpcode` = 200 or an `osascript` child of `MyApp`, or a running `rich-cf-2.exe` beyond immediate exit.
2. For tiers (b) and (c), check which processes touched browser credential files:

```kql
// Author: Jarmi
DeviceFileEvents
| where Timestamp > datetime(2026-12-10 17:00:00)
| where FileName in~ ("cookies.sqlite", "logins.json", "key4.db")
| where InitiatingProcessFileName !in~ ("firefox.exe", "firefox", "<add_known_backup_agents>")
| project Timestamp, DeviceName, FolderPath, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine
```

3. On macOS tier (c) hosts, pull the process tree under `osascript` from ESF / EDR and the Unified Log for AppleScript-driven actions (`log show --predicate 'process == "osascript"' --start "2026-12-10"`).
4. List secrets present on each host profile: browser-saved passwords and sessions, API tokens used by the MCP client and other AI tooling, SSH keys, cloud CLI credentials, crypto wallet files. Cross-check identity logs for sign-ins from new IPs or devices for those users after the execution time.
5. Review recent outbound crypto transfers initiated from tier (b) / (c) hosts for destination addresses that do not match the intended recipient (clipboard swap).

## Expected results

- Tier (a): dropper ran without network success - rotation is still prudent (code executed in the user context) but lower urgency.
- Tier (b) / (c): browser files read by a non-browser process, new-device sign-ins after execution, or mismatched crypto destinations confirm impact.

## False positives

- Backup, sync and EDR agents reading browser profile files; allowlist them explicitly.
- Socket's failed-probe observation does not clear a host by itself: absence of network evidence may be a logging gap.

## Action on match

- Rotate in this order: browser-saved passwords and session cookies (revoke sessions at the IdP and at critical SaaS), API keys and tokens on the host, SSH and cloud CLI credentials, then move crypto funds to fresh wallets created on a clean device.
- Reimage tier (c) hosts; for tier (a) / (b), remove artifacts, pin the clean version and monitor.
- Block `x132v.com` and `adoptionsanjose.com` at DNS and proxy; keep the Suricata rules for retro-hunting.

## Knowledge

When a lab run shows a payload failing, scope by what the code was designed to reach, not by what it achieved in one sandbox. A developer desktop running AI tooling concentrates browser sessions, API keys and wallets in one user profile.
