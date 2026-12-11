---
date: 2026-12-11
title: "LawfulRAT: a Rust macOS RAT and infostealer that drives the victim's signed-in browser from a hidden virtual display"
clusters: ["Unattributed (LawfulRAT operator)"]
cluster_country: "Not attributed"
techniques_enterprise: [T1204.002, T1036.005, T1553.001, T1543.001, T1546.004, T1546, T1071.001, T1573.002, T1090, T1185, T1539, T1056.001, T1056.002, T1555.001, T1115, T1113, T1123, T1125, T1059.002, T1059.004]
techniques_ics: []
platforms: [macos]
sectors: [finance, cryptocurrency, software-development, technology]
category: malware-re
---

# LawfulRAT: a Rust macOS RAT and infostealer that drives the victim's signed-in browser from a hidden virtual display

## TL;DR

Jamf Threat Labs published LawfulRAT on 2026-12-07: a two-stage Rust macOS remote access trojan and infostealer found as an undetected 3.2 MB disk image on VirusTotal, posing as a TradingView installer. Once the user overrides Gatekeeper it installs under a fake `com.apple.updateservice` name, survives through four mechanisms (LaunchAgent, `.zshrc`, global git hooks, a repair LaunchAgent) and tunnels to Cloudflare-fronted relays over WebSocket. Its signature trick is a hidden `CGVirtualDisplay` plus a Chromium DevTools session on a copy of the victim's profile, so the operator works inside already-authenticated browser sessions without anything appearing on screen. Targets are crypto users and developers (wallets, seed-phrase prompts, `~/.ssh`, `~/.aws`). Jamf reports no attribution, no victim count and no delivery page; the executable was created 2026-11-26, so the sample is about two weeks old.

## Attribution and confidence

- **Cluster:** none. Jamf names the family after an encrypted label (`RRA-LAWFUL-SUPPORT-SESSION-V1`) and does not attribute it. Confidence in the technical description: **high** (static and dynamic analysis of one sample set). Confidence in any actor link: **none**.
- **Vendor / date:** Jamf Threat Labs, 2026-12-07; secondary coverage BleepingComputer and CSO Online 2026-12-08.
- **Overlap check:** Jamf explicitly does not link LawfulRAT to the fake TradingView payload documented by SafeDep in August 2026. The shared lure brand is not evidence of shared operators.

| Signal | Observation | Weight |
|---|---|---|
| Lure | TradingView-style icon, volume `SystemInstall` | Weak (common brand lure) |
| Language / tooling | Rust, tokio, rustls, bincode, objc2; custom `encstr` string crate | Neutral |
| Infrastructure | Two relay domains registered early September 2026 behind Cloudflare | Neutral |
| Victimology | Wallet, seed-phrase and developer-secret collection | Financially motivated, assessed |

**Genealogy in this repo:** no prior LawfulRAT case. The closest macOS cases are earlier infostealer and ClickFix entries under `byPlatform/macos/`; LawfulRAT differs by adding hands-on operator control (hidden display and CDP) on top of theft.

## Kill chain — summary table

| Stage | MITRE | Detail |
|---|---|---|
| 1. Delivery | T1204.002, T1036.005, T1553.001 | Fake TradingView `.dmg` (four filenames), ad-hoc signed, user must choose Open Anyway |
| 2. Install | T1036.005, T1059.004 | Copies itself to `~/Library/Application Support/com.apple.updateservice/core`, writes `.lock`, `hlp`, `.repair` |
| 3. Persistence | T1543.001, T1546.004, T1546 | LaunchAgent, `.zshrc` line, global git hooks, repair LaunchAgent every 300 s |
| 4. C2 | T1071.001, T1573.002, T1090 | HTTPS 443 to two Cloudflare relays, WebSocket tunnel, inner mutual TLS, bincode protocol |
| 5. Hidden control | T1185, T1539, T1113 | `CGVirtualDisplay` plus Chromium with `--remote-debugging-port` on a copied profile |
| 6. Collection | T1056.002, T1555.001, T1552.001 | Fake Software Update prompt, keychain dump, wallets, password managers, developer secrets |
| 7. Surveillance | T1056.001, T1115, T1123, T1125 | `klh` keylogger helper, clipboard address swap, screen, webcam and microphone capture |

![LawfulRAT kill chain](./kill_chain.svg)

The left lane follows the Mac from the DMG to the four persistence layers and the hidden-control and collection modules; the right lane holds what the operator side exposes (relay pool, tunnel protocol, string hiding, repair logic, attribution gaps). Red boxes are the stages where defenders get the most reliable signal: the persistence layer (Sigma 01/02, YARA), the relay (Suricata) and the Chromium debug launch (Sigma 03).

## Stage-by-stage detail

### 1. Delivery: fake TradingView disk image

Jamf found one 3.2 MB DMG on VirusTotal that no engine flagged, uploaded four times in about 56 hours from four countries under four names (`Modular Character Mega Bundle.dmg`, `LX480Essentials.dmg`, `Tracery.dmg`, `NormalScanner.dmg`). The volume is `SystemInstall` and contains `SystemInstall.app` with a TradingView-style icon. The app is ad-hoc signed, not notarized and has no Developer ID, so Gatekeeper blocks it under quarantine until the user uses System Settings > Privacy & Security > Open Anyway. The delivery page was not recovered.

```text
SHA256 (dmg)  ba13b482dcce907cabd1650215085addc929b6aaf5de487e5839ce05267ed390
Signing id    com.apple.tradingview.f2ad7be9   (ad-hoc, no Team ID)
CDHash        7cf85cf129669b709dac2e75b4a13d2f3bd1f2f6
```

MITRE: T1204.002 User Execution: Malicious File; T1036.005 Match Legitimate Name; T1553.001 Gatekeeper Bypass (user-assisted).

### 2. Install

The universal Mach-O (x86_64 + arm64, about 4.5 MB, Rust) takes a `.lock` file, pauses about 10 seconds, copies itself to `core` and records the original Resources path in `hlp`. It then writes persistence, runs `ioreg -c IOPlatformExpertDevice -d 2` to derive a device ID from hardware UUID and serial, and does a DNS lookup. A launchd-started `core` connects to the relay on 443 and waits for the operator.

```text
~/Library/Application Support/com.apple.updateservice/{core,.lock,hlp,.repair}
```

MITRE: T1036.005, T1059.004 Unix Shell, T1082 System Information Discovery.

### 3. Persistence: four overlapping mechanisms

1. `~/Library/LaunchAgents/com.apple.updateservice.plist` (`RunAtLoad` true, `KeepAlive` on unsuccessful exit).
2. A line appended to `~/.zshrc` that starts `core` in the background with `& disown` when executable.
3. `~/.githooks/post-checkout`, `pre-commit` and `post-merge`, each launching `core` and exiting 0, activated by setting the **global** git config `core.hooksPath` to `~/.githooks`. Every developer commit, checkout or merge therefore restarts the implant.
4. `~/Library/LaunchAgents/com.apple.updateservice.repair.plist` (`StartInterval` 300) runs `.repair`, which restores removed components.

Jamf documents two bugs in the repair logic: the binary-restore branch copies the script itself (`$0`) over `core`, and the quoted heredoc (`'PLIST_EOF'`) leaves literal `$LABEL` and `$EXE` in the restored plist, so a restored plist is broken. Removing only one layer is still a failure: any surviving layer rebuilds the others in principle.

MITRE: T1543.001 Launch Agent; T1546.004 Unix Shell Configuration Modification; T1546 Event Triggered Execution (git hooks, no dedicated sub-technique in use here).

### 4. Command and control

The agent speaks HTTPS to one of two relay domains on port 443 (both Cloudflare-proxied) and upgrades to a WebSocket at `/rra/v1/tunnel` with subprotocol `rra-tunnel-v1`. Inside the WebSocket it runs a second, mutual TLS session using private CAs (`RRA-Hub-Inner-Server-CA`, client certificate `RRA-Shared-Agent` from `RRA-Agent-Client-CA`), so payload content is invisible without endpoint visibility. A separate support tunnel (`/rra/support/v1/tunnel`, `rra-support-tunnel-v1`, header `X-RRA-Support-Capability`) carries live remote-control sessions. Messages are length-prefixed bincode with 35 variants. The HTTP User-Agent is a stock Chrome 124 on macOS string and is not a usable detection.

```text
ministryofsound2026[.]digital:443   serevantaitalio[.]pro:443   support[.]serevantaitalio[.]pro
```

MITRE: T1071.001 Web Protocols; T1573.002 Asymmetric Cryptography; T1090 Proxy.

### 5. Hidden desktop and browser control

`rra:hvnc:create` uses the private `CGVirtualDisplay` API to create a 1920x1080 at 60 Hz display named "HVNC Display"; if that fails, windows are moved off-screen at (-32000, -32000). `rra:cdp:launch` starts Chrome, Brave, Edge or Opera with `--remote-debugging-port` and a `--user-data-dir` pointing at a **copy** of the victim's profile, then drives it through the Chrome DevTools Protocol: navigate, type, click, scroll, key, `Runtime.evaluate`, screenshot and `Network.setCookie` for cookie injection. The operator therefore acts inside already authenticated sessions, which is why password resets alone do not close the exposure.

MITRE: T1185 Browser Session Hijacking; T1539 Steal Web Session Cookie; T1113 Screen Capture.

### 6. Credential and secret collection

- A fake "Software Update" password dialog through `osascript`, validated with `/usr/bin/dscl`; it stops after three failures.
- Fake Ledger Live and Trezor Suite recovery-phrase prompts.
- `rra:steal` sweep: Chromium browsers and Safe Storage keychain entries, Firefox, Safari cookies, `security dump-keychain`, 1Password, Bitwarden, KeePassXC, many wallets, Telegram, Signal, Discord, Apple Notes, `~/Library/Messages/chat.db`, `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.npmrc`, `~/.docker`, `~/.kube` and `.env` files.
- TCC workaround: a `tcc_proxy` module has Finder duplicate protected files through `osascript`, and the agent opens the Privacy_AllFiles, ScreenCapture, Accessibility and ListenEvent panes to prompt the user.

MITRE: T1056.002 GUI Input Capture; T1555.001 Keychain; T1552.001 Credentials In Files; T1059.002 AppleScript.

### 7. Surveillance and staging

The `klh` helper (arm64 Rust, 339 KB) installs a `CGEventTap` keylogger with a 512 KB rolling buffer and a 120 second runtime, locking on `~/Library/Updates/.klh.lock` and writing `~/Library/Updates/.kls`; it has no network code, the main agent collects the output. A clipper swaps copied BTC, ETH, SOL and TRX addresses. Screenshots, webcam and microphone capture are available, and archives are built with `/usr/bin/zip` in `~/Library/Updates` (a folder that does not exist on a default macOS).

MITRE: T1056.001 Keylogging; T1115 Clipboard Data; T1123 Audio Capture; T1125 Video Capture; T1074.001 Local Data Staging.

## RE notes

| Component | SHA256 | Lang | Packer | Notes |
|---|---|---|---|---|
| Agent (universal) | `10ac82920e7ade71c8b9d654073a968386ae5117b9c9b85ea783c9c1f6214fb5` | Rust | None reported | Ad-hoc signed `com.apple.tradingview.f2ad7be9`; also copied as `core` |
| Agent x86_64 slice | `2d0bbf1352cf8d7395eacb7c4bf8b53fe56690bdcbb58ca66548ea7c4dc2364a` | Rust | None reported | 785 encrypted strings recovered from the arm64 slice |
| Agent arm64 slice | `19f19d82b01c6f00630fb961938403890f4b77a29af37ff725b7b6554d7e6e9a` | Rust | None reported | Source paths such as `relay_pool.rs`, `ws_tunnel.rs`, `vdsp.rs`, `brw.rs` |
| `klh` helper | `071b74b0b46000f898d7073d87389c9c076c561c689b4bc8aebd742c16993e43` | Rust | None reported | `CGEventTapCreate`, `CGEventKeyboardGetUnicodeString`; signing id `klh-1e78a0eae39e7390` |

Strings are hidden with a custom `encstr` crate: each string has a 64-bit seed and an xorshift64* keystream (`x ^= x>>12; x ^= x<<25; x ^= x>>27; byte = (x * 0x2545F4914F6CDD1D) >> 56`). Practical consequence for defenders: relay domains, paths and command names are **not** reliably present in cleartext in the Mach-O, so the YARA file targets on-disk persistence text, code-signing identifiers and, at low confidence only, Rust source-file names. Crates seen: tokio, rustls, ring, bincode, objc2. Command families use an `rra:` prefix (`sys`, `persist`, `shot`, `webcam`, `mic`, `keylog`, `clip`, `tcc`, `passwd`, `seed`, `steal`, `cdp`, `hvnc`, `ps`, `app`).

## Detection strategy

### Telemetry that matters

- **macOS Endpoint Security / Defender for Endpoint on macOS:** `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents`, `DeviceEvents` (process, file and network telemetry).
- **File creation:** `~/Library/LaunchAgents/`, `~/Library/Application Support/com.apple.updateservice/`, `~/.githooks/`, `~/.zshrc`, `~/.gitconfig`, `~/Library/Updates/`.
- **Process command lines:** `git config`, `launchctl`, `osascript`, `dscl`, `security`, `ioreg`, `zip`, Chromium family with debug flags.
- **Network:** TLS SNI and DNS to the relay domains; WebSocket upgrade only where TLS is decrypted.
- **TCC and Gatekeeper:** unexpected Screen Recording or Input Monitoring prompts for a binary under Application Support.

### Detection coverage

| Engine | File | Logic |
|---|---|---|
| Sigma | `sigma/01_lawfulrat_launchagent_com_apple_updateservice_plist_created.yml` | `com.apple.updateservice` LaunchAgent plists and writes to the staging folder |
| Sigma | `sigma/02_lawfulrat_git_global_core_hookspath_set_to_githooks.yml` | `git config` setting `core.hooksPath` globally or to `.githooks` |
| Sigma | `sigma/03_chromium_remote_debugging_port_with_user_data_dir_from_non_user_parent.yml` | Chromium browsers with debug port and custom profile from a non-user parent |
| Sigma | `sigma/04_dscl_authonly_password_validation_after_osascript_fake_dialog.yml` | `dscl -authonly` after an `osascript` password dialog |
| KQL | `kql/k1_lawfulrat_persistence_triad_launchagent_zshrc_githooks.kql` | Persistence triad scored per device |
| KQL | `kql/k2_hidden_chromium_cdp_session_and_relay_egress.kql` | Debug-port browsers plus relay-domain egress |
| KQL | `kql/k3_fake_software_update_prompt_dscl_tcc_and_collection.kql` | Fake prompt, keychain dump, privacy panes, staging and keylogger files |
| YARA | `yara/lawfulrat_macos.yar` | Persistence text on disk (high), code-signing ids (medium), Rust paths (low) |
| Suricata | `suricata/lawfulrat_macos.rules` | SNI and DNS for relay domains; WebSocket path where TLS is decrypted |

Not compile-tested: YARA and Suricata rules were checked only by the repo validator, not by `yarac` or `suricata -T`. The exact `.zshrc` line, whether `core.hooksPath` is set by the git CLI or by editing the file, the CDP port and the copied-profile path are not published, so those detections are generic and labelled as such.

### Threat hunting hypotheses

- **H1** (PEAK): a Mac holds the persistence triad (`com.apple.updateservice` LaunchAgent, `.zshrc` append, global `core.hooksPath`) - [hunts/peak_h1_persistence_triad_launchagent_zshrc_githooks.md](./hunts/peak_h1_persistence_triad_launchagent_zshrc_githooks.md)
- **H2** (PEAK): a Chromium browser runs with a debug port and a copied profile while no developer tooling explains it, possibly with a virtual display - [hunts/peak_h2_hidden_chromium_cdp_and_virtual_display.md](./hunts/peak_h2_hidden_chromium_cdp_and_virtual_display.md)
- **H3** (PEAK): a fake Software Update prompt, `dscl` validation and TCC prompts for a binary under Application Support - [hunts/peak_h3_fake_software_update_prompt_dscl_and_tcc_prompts.md](./hunts/peak_h3_fake_software_update_prompt_dscl_and_tcc_prompts.md)

## Incident response playbook

### First 60 minutes (triage)

1. Isolate the Mac from the network but keep it powered on; the agent is a live operator tool, so assume a session may be open.
2. Check the four persistence layers before touching any of them (see commands below) and record timestamps.
3. Identify whether the user opened a `SystemInstall` / TradingView-named DMG and when (`~/Downloads`, quarantine database).
4. List running processes from `Application Support/com.apple.updateservice` and any Chromium process with `--remote-debugging-port`.
5. Pull DNS and proxy logs for the two relay domains and the support host to scope other endpoints.
6. Treat everything the user logged into on that Mac as exposed (browser sessions, wallets, SSH keys, cloud keys) and start rotation planning in parallel.

### Artifacts to collect

| Artifact | Path | Tool | Why |
|---|---|---|---|
| Agent and helper | `~/Library/Application Support/com.apple.updateservice/` | `ls -la@`, `shasum -a 256`, `codesign -dvvv` | Hash, signing id `com.apple.tradingview.f2ad7be9`, timestamps |
| LaunchAgents | `~/Library/LaunchAgents/com.apple.updateservice*.plist` | `plutil -p`, `launchctl print` | Persistence and repair logic |
| Shell profile | `~/.zshrc`, `~/.zprofile` | `grep` | Appended launcher line |
| Git hooks | `~/.githooks/`, `~/.gitconfig` | `git config --global --get core.hooksPath` | Hook-based re-launch |
| Staging | `~/Library/Updates/` | `ls -laR` | Archives, `.kls` keylog output, `.klh.lock` |
| Copied browser profile | temp or user-data-dir from the debug command line | `ps -axo pid,ppid,command` | What the operator drove |
| Unified log | `log show` for `osascript`, `dscl`, `tccd` | `log show --last 7d` | Fake prompt and TCC events |
| Quarantine events | `~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2` | `sqlite3` | Download origin of the DMG |

### IR queries and commands

```bash
# Persistence triad
ls -la "$HOME/Library/Application Support/com.apple.updateservice/" "$HOME/Library/Updates/" 2>/dev/null
ls -la "$HOME/Library/LaunchAgents/" | grep -i updateservice
grep -n 'updateservice' "$HOME/.zshrc" "$HOME/.zprofile" 2>/dev/null
git config --global --get core.hooksPath; ls -la "$HOME/.githooks" 2>/dev/null
launchctl list | grep -i updateservice

# Code signature of the agent (ad-hoc signing id is the key signal)
codesign -dvvv "$HOME/Library/Application Support/com.apple.updateservice/core" 2>&1 | grep -E 'Identifier|Signature|TeamIdentifier'
shasum -a 256 "$HOME/Library/Application Support/com.apple.updateservice/core"

# Debug-port browsers and unexpected Screen Recording grants
ps -axo pid,ppid,command | grep -E 'remote-debugging-port' | grep -v grep
sqlite3 "$HOME/Library/Application Support/com.apple.TCC/TCC.db" "select service,client,auth_value from access where service in ('kTCCServiceScreenCapture','kTCCServiceListenEvent','kTCCServiceAccessibility');" 2>/dev/null
```

```kql
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has_any ("ministryofsound2026.digital", "serevantaitalio.pro")
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath, RemoteUrl, RemoteIP
```

### Containment, eradication, recovery

- **Containment:** isolate the host, block the two relay domains and the support host at DNS and proxy, revoke browser sessions server-side for every account the user was signed in to.
- **Eradication:** remove all four layers in one pass, in this order: unload both LaunchAgents with `launchctl bootout`, delete the plists, stop `core`, remove the `.zshrc` line, run `git config --global --unset core.hooksPath` and delete `~/.githooks`, then delete the Application Support folder and `~/Library/Updates`. Re-check afterwards; the repair agent can recreate pieces if one survives.
- **Credentials:** rotate wallet seeds (move funds to new wallets), SSH keys, cloud keys, npm and git tokens, password-manager master credentials and any account whose cookies were in the browser profile. Sign out all sessions rather than only resetting passwords: cookie injection and live DevTools sessions survive a reset.
- **Exit criteria:** no `updateservice` artifacts, no `core.hooksPath` override, no debug-port browsers, no relay traffic for 14 days on the endpoint and across the fleet, and all rotated secrets confirmed.
- **Do NOT:** delete only the LaunchAgent and call it clean; reset only the password; power the Mac off before triage if you need memory; trust the stock Chrome 124 User-Agent as a signal; assume a clean Gatekeeper state means the user never ran the app.

### Recovery validation

Rebuild the endpoint from a known-good image when wallets, keychain or developer secrets were present. Re-run Sigma 01-04 and KQL k1-k3 against the fleet for 30 days, confirm the git `core.hooksPath` is unset on developer machines, and verify no Screen Recording or Input Monitoring grants exist for unknown binaries.

## IOCs

Full list in [iocs.csv](./iocs.csv) (36 rows). Top entries:

| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| sha256 | `ba13b482dcce907cabd1650215085addc929b6aaf5de487e5839ce05267ed390` | Disk image `SystemInstall` | high | Jamf 2026-12-07 |
| sha256 | `10ac82920e7ade71c8b9d654073a968386ae5117b9c9b85ea783c9c1f6214fb5` | Agent universal Mach-O | high | Jamf 2026-12-07 |
| sha256 | `071b74b0b46000f898d7073d87389c9c076c561c689b4bc8aebd742c16993e43` | `klh` keylogger helper | high | Jamf 2026-12-07 |
| domain | `ministryofsound2026[.]digital` | Relay, port 443, Cloudflare | medium | Jamf 2026-12-07 |
| domain | `serevantaitalio[.]pro` | Relay, port 443, Cloudflare | medium | Jamf 2026-12-07 |
| domain | `support[.]serevantaitalio[.]pro` | Support tunnel host | medium | Jamf 2026-12-07 |
| url | `/rra/v1/tunnel` | WebSocket path, subprotocol `rra-tunnel-v1` | medium | Jamf 2026-12-07 |
| url | `/rra/support/v1/tunnel` | Support WebSocket path | medium | Jamf 2026-12-07 |
| path | `~/Library/Application Support/com.apple.updateservice/core` | Persistent agent copy | high | Jamf 2026-12-07 |
| path | `~/Library/LaunchAgents/com.apple.updateservice.plist` | Main LaunchAgent | high | Jamf 2026-12-07 |
| path | `~/Library/LaunchAgents/com.apple.updateservice.repair.plist` | Repair LaunchAgent, 300 s | high | Jamf 2026-12-07 |
| path | `~/.githooks/post-checkout` | Git hook (also pre-commit, post-merge) | high | Jamf 2026-12-07 |
| string | `com.apple.tradingview.f2ad7be9` | Ad-hoc signing identifier | high | Jamf 2026-12-07 |
| ipv4 | `188.114.96.0` | Cloudflare, shared, weak | low | Jamf 2026-12-07 |
| note | Indicators decay | Executable created 2026-11-26; relay domains registered early Sept 2026 | medium | Jamf 2026-12-07 |

KEV: no CVE is associated with this case, so there is no `kev.md`. The infection relies on user override of Gatekeeper, not on a vulnerability.

## Secondary findings

- **Developer-targeted persistence through git hooks:** setting the global `core.hooksPath` turns every commit, checkout and merge on the machine into a relaunch trigger. Review `git config --global --list` as part of developer-endpoint baselines; the same trick works for any implant on a developer Mac.
- **Hidden-display session theft is the real risk:** the operator does not need passwords when it can run a DevTools session on a copy of the signed-in profile and inject cookies. This shifts response from "reset the password" to "revoke sessions and rotate secrets".
- **Sample freshness:** the executable was created 2026-11-26 and the relay domains registered in early September, so infrastructure and hashes will age quickly. The same DMG appeared on VirusTotal four times in 56 hours under different names, which suggests rapid re-submission by the operator or by testers; Jamf does not say which.

## Pedagogical anchors

- On macOS, a user-level persistence implant that uses four independent mechanisms must be removed as a set; practice listing LaunchAgents, shell profiles and git configuration in every Mac triage.
- A name starting with `com.apple.` in a **user** LaunchAgents folder or Application Support is a masquerading signal when the binary is ad-hoc signed with no Team ID: check the signature, not the name.
- Encrypted strings change what a YARA rule can target: when the vendor says strings are hidden, write rules on what the malware writes to disk (plists, scripts) and on signing metadata, and label the rest low confidence.
- Browser-session control (CDP on a copied profile) defeats MFA after the fact; detect the launch flags `--remote-debugging-port` plus `--user-data-dir`, and respond by revoking sessions.
- Gatekeeper is a speed bump, not a control: Open Anyway turns an unsigned DMG into code execution, so user-awareness and EDR rules for ad-hoc-signed binaries running from `~/Library` matter.

## What's in this folder

| File | Purpose | Link |
|---|---|---|
| README.md | This case write-up. | [README.md](./README.md) |
| kill_chain.svg | Two-lane kill chain diagram (template A). | [kill_chain.svg](./kill_chain.svg) |
| iocs.csv | Full indicator list (36 rows) with context and confidence. | [iocs.csv](./iocs.csv) |
| sigma/ | Four Sigma rules (LaunchAgent, git hooksPath, debug-port Chromium, dscl prompt validation). | [sigma/](./sigma/) |
| kql/ | Three KQL hunts for Defender XDR on macOS. | [kql/](./kql/) |
| yara/lawfulrat_macos.yar | Three YARA rules for on-disk persistence text, signing ids and Rust path names. | [yara/lawfulrat_macos.yar](./yara/lawfulrat_macos.yar) |
| suricata/lawfulrat_macos.rules | Three Suricata rules (SNI, DNS, WebSocket path). | [suricata/lawfulrat_macos.rules](./suricata/lawfulrat_macos.rules) |
| hunts/ | Three PEAK hunts H1-H3. | [hunts/](./hunts/) |

## Sources

- [LawfulRAT: a Rust-based macOS RAT that labels its remote control sessions as lawful support - Jamf Threat Labs, 2026-12-07](https://www.jamf.com/blog/lawfulrat-macos-rat/)
- [New macOS malware hides remote access behind virtual display - BleepingComputer](https://bleepingcomputer.com/news/security/new-macos-malware-hides-remote-access-behind-virtual-display)
- [LawfulRAT turns your Mac into a hidden remote workstation - CSO Online](https://www.csoonline.com/article/4258467/lawfulrat-turns-your-mac-into-a-hidden-remote-workstation.html)
- [LawfulRAT macOS RAT, Rust malware - SecurityOnline](https://securityonline.info/lawfulrat-macos-rat-rust-malware/)
