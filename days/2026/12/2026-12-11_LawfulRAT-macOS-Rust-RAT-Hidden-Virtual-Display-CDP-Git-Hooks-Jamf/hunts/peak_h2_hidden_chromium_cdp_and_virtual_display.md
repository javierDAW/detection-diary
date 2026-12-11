# PEAK hunt H2 - Hidden browser control: Chromium with --remote-debugging-port and a copied --user-data-dir, off-screen windows and CGVirtualDisplay creation

> Limits: derived from Jamf Threat Labs (2026-12-07). Jamf documents the private `CGVirtualDisplay` API (1920x1080@60Hz display named "HVNC Display"), the off-screen fallback at (-32000,-32000), the Chromium family targeted (Chrome, Brave, Edge, Opera), the two launch flags and the CDP actions. It does NOT publish the debugging port number, the location of the copied profile or a verbatim command line. Most macOS EDRs do not log virtual-display creation; step 4 relies on Jamf Protect / ESF or a live check and is best effort.

## Prepare

**Hypothesis.** If LawfulRAT (or any HVNC-style macOS RAT) is operating a victim's authenticated web sessions, a Chromium browser process will be started by a non-user parent with both `--remote-debugging-port` and `--user-data-dir` pointing to a copy of the real profile (a path that is not the default `~/Library/Application Support/Google/Chrome` and often sits in a temp or hidden folder), its windows will be invisible to the user, and a local client will hold a TCP session to the debugging port on loopback.

**ATT&CK.** T1185 (Browser Session Hijacking), T1539 (Steal Web Session Cookie), T1113 (Screen Capture), T1564 (Hide Artifacts), T1071.001 (Web Protocols).

**Data sources.** MDE for macOS `DeviceProcessEvents` + `DeviceNetworkEvents` (KQL `../kql/k2_hidden_chromium_cdp_session_and_relay_egress.kql`), Sigma `../sigma/03_chromium_remote_debugging_port_with_user_data_dir_from_non_user_parent.yml`, Suricata `../suricata/lawfulrat_macos.rules` for relay egress, Jamf Protect / ESF `exec` events, live response.

**Scope window.** 2026-09-01 to today.

## Execute

1. Fleet search for Chromium launches carrying both flags; group by parent path and user-data-dir (KQL k2). Discard parents that are sanctioned automation (Playwright / Puppeteer / chromedriver / IDEs).
2. For each remaining hit, confirm whether the `--user-data-dir` is a copy of a real profile (presence of `Default/Cookies`, `Default/Login Data`, `Local State` in a non-standard path):

```bash
# Author: Jarmi
ps -axo pid,ppid,user,command | grep -E -- '--remote-debugging-port' | grep -v grep
lsof -nP -iTCP -sTCP:LISTEN | grep -Ei 'chrome|brave|edge|opera'
lsof -nP -iTCP@127.0.0.1 -sTCP:ESTABLISHED | grep -v -Ei 'chrome|brave|edge|opera'
```

The third command lists the local client side of the CDP session; a binary under `~/Library/Application Support/com.apple.updateservice/` is a confirmed hit.
3. Check whether the browser windows are on-screen. Off-screen windows at negative coordinates near -32000 are a strong HVNC fingerprint:

```bash
# Author: Jarmi
osascript -e 'tell application "System Events" to get {name, position} of every window of (every process whose name contains "Chrome")'
```

4. Check for extra displays the user did not attach: `system_profiler SPDisplaysDataType` (look for a 1920x1080 display with an unexpected name such as "HVNC Display") and, where Jamf Protect / ESF telemetry is available, process activity in `CoreGraphics` virtual-display creation from non-display software.
5. Correlate with egress to the relay domains (`ministryofsound2026.digital`, `serevantaitalio.pro`, `support.serevantaitalio.pro`) from the same host in the same window.

## Expected results

- Benign: CDP flags only from test runners, IDEs or CI agents, with a throwaway profile in a project or temp folder and visible windows; no unexplained virtual displays.
- Suspicious: CDP-enabled browser whose parent is an unsigned / ad-hoc signed binary in Application Support, a user-data-dir that holds a copy of the user's real cookies and logins, windows at (-32000,-32000), a phantom display, and concurrent relay egress.

## False positives

- Web developers running headed or headless Chrome via Puppeteer or Playwright from unusual parents (shell scripts, Python).
- Screen-sharing or display-management utilities (BetterDisplay, DisplayLink, Sidecar) legitimately create virtual displays.

## Action on match

- Isolate the host; collect process tree, open sockets, the copied profile folder and the staging directory before killing processes.
- Revoke all web sessions the victim holds (IdP sign-out everywhere, SaaS session revocation, cloud console sessions, exchange and wallet sessions); MFA does not protect cookies already replayed in the real browser profile.
- Continue with H1 (persistence) and H3 (credential prompts and TCC).

## Knowledge

An HVNC on macOS does not need to steal cookies off the box: it drives the victim's own browser, from the victim's IP, with the victim's fingerprint, on a display the victim cannot see. Session-anomaly detection on the server side will see nothing unusual, so the endpoint process tree is where to catch it.
