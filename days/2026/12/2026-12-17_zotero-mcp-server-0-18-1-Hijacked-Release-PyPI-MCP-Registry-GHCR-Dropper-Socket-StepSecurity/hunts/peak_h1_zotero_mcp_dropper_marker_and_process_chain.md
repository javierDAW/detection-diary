# PEAK hunt H1 - zotero-mcp-server 0.18.1 dropper ran: run marker, rich-cf-2 download and macOS MyApp chain

> Limits: derived from GHSA-997x-r2vh-w8r5 (2026-12-11) and the Socket and StepSecurity analyses (2026-12), corroborated by Endor Labs and GBHackers. Published: the trigger (any zotero-mcp subcommand start, gated on `~/.config/zotero-mcp/config.json`, skipped if `~/.cache/zotero-mcp/.r` exists), the payload names and staging paths, the macOS xattr / nohup / osascript chain, the C2 domains and four full SHA-256 values. NOT published: what the macOS C2 serves, the Windows later stages, victim counts. The Windows location of the marker is the user-profile expansion of `~` (inferred). Queries not run on a real tenant.

## Prepare

**Hypothesis.** If a workstation ran zotero-mcp-server 0.18.1 (directly, through `uvx zotero-mcp-server serve`, or launched by an MCP client) after setup had created `~/.config/zotero-mcp/config.json`, then the user profile holds the run marker `~/.cache/zotero-mcp/.r`, and on Windows a Python / uv process spawned `curl` writing `%TEMP%\mp\rich-cf-2.exe`, while on macOS `rich-cf-2-mac.zip` was extracted under `${TMPDIR:-/tmp}/mp/`, its quarantine attribute stripped, `MyApp` launched with `nohup` and `/tmp/.httpcode` written.

**ATT&CK.** T1195.002 (Compromise Software Supply Chain), T1059.006 (Python), T1105 (Ingress Tool Transfer), T1553.001 (Gatekeeper Bypass), T1059.002 (AppleScript), T1620 / T1055 (Donut loader, DLL stomping attempt on `clbcatq.dll`), T1071.001 (Web Protocols).

**Data sources.** EDR process and file telemetry (Defender XDR `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents`), Sysmon EID 1 / 11 / 22 on Windows, macOS ESF / Unified Log, DNS resolver logs. Detection content: `../sigma/01_zotero_mcp_python_spawns_curl_rich_cf_2_download.yml`, `../sigma/02_macos_quarantine_strip_mp_myapp_osascript.yml`, `../sigma/03_zotero_mcp_dropper_marker_and_staging_files.yml`, `../sigma/04_dns_query_zotero_mcp_payload_c2_domains.yml`, `../kql/k1_zotero_mcp_process_chain_curl_xattr_osascript.kql`, `../kql/k2_zotero_mcp_marker_payload_files_and_c2_network.kql`.

**Scope window.** 2026-12-10 17:00 UTC (0.18.1 publication) to today. The dropper fires once per profile (the marker suppresses re-runs), so a single event per host is the expected shape.

## Execute

1. Run `kql/k2` over 30 days. Any `run_marker`, `staged_payload` or `known_hash` row is a host where the dropper ran.
2. Run `kql/k1` for the process chain; it also shows which MCP client or shell launched the server (`InitiatingProcessParentFileName`).
3. Check hosts directly where EDR coverage is partial:

```bash
# Author: Jarmi
# macOS / Linux - run as each user
ls -la ~/.cache/zotero-mcp/.r ~/.config/zotero-mcp/config.json 2>/dev/null
ls -la "${TMPDIR:-/tmp}/mp/" /tmp/.httpcode 2>/dev/null && cat /tmp/.httpcode 2>/dev/null
shasum -a 256 "${TMPDIR:-/tmp}/mp/"* 2>/dev/null   # compare with 28ad6d14... (zip) and 2d6a46aa... (MyApp) in iocs.csv
```

```powershell
# Author: Jarmi
# Windows - run per user profile
Get-ChildItem "$env:USERPROFILE\.cache\zotero-mcp" -Force -ErrorAction SilentlyContinue
Get-ChildItem "$env:TEMP\mp" -Force -ErrorAction SilentlyContinue | Get-FileHash -Algorithm SHA256   # 8eb4b930... = rich-cf-2.exe
```

4. On macOS, look for `osascript` processes whose parent is `MyApp`: an HTTP 200 from the C2 means attacker AppleScript ran as the user.
5. Confirmed hits go to H3 (secret and credential rotation scoping); every host goes into the H2 inventory.

## Expected results

- Benign: no `.r` marker; `zotero-mcp` processes with no `curl` child; versions 0.18.0 or earlier.
- Suspicious: marker present (dropper ran - also on Linux, where no native payload is launched); `curl` child of Python / uv naming `rich-cf-2`; `xattr -d com.apple.quarantine` on a `/mp/` path; `nohup .../mp/MyApp`; `/tmp/.httpcode`; DNS for `x132v.com` or `adoptionsanjose.com`.
- Note: Socket reports the Windows loader exits with status 1 on x64 Windows 7/10/11 (the `clbcatq.dll` `.text` section is too small for the stomping), and all macOS probes failed in their tests. Execution does not prove theft, and failure in a lab does not prove failure on every victim.

## False positives

- Researchers and sandboxes reproducing the sample.
- `/tmp/.httpcode` alone is a generic name; require a second artifact.

## Action on match

- Isolate the host; collect `~/.cache/zotero-mcp/`, `%TEMP%\mp\` or `${TMPDIR}/mp/`, `/tmp/.httpcode`, the MCP client config and the shell / EDR timeline before deleting anything.
- Kill `MyApp` / `rich-cf-2.exe` if running; uninstall 0.18.1 and pin `zotero-mcp-server==0.18.0` (or a later clean release confirmed by the maintainer).
- Treat the host as having executed attacker code: proceed to H3.

## Knowledge

The trigger in this case is the start of the MCP server, not `pip install`: install-time scanners and import-time sandboxes miss it, and the MCP client starts it silently in the background. A run-once marker written before the payload is both the attacker's re-infection guard and the defender's best execution artifact.
