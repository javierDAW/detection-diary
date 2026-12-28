---
date: 2026-12-25
title: "SUOMIRAT: a Rust backdoor delivered by ClickFix through KongTuke, hidden behind a signed Embarcadero binary, with an operator-triggered worm"
clusters: ["REF1732 (Elastic cluster, unattributed)"]
cluster_country: "Unattributed"
techniques_enterprise: [T1189, T1204.004, T1059.003, T1105, T1574.002, T1620, T1027, T1568.002, T1071.001, T1573.002, T1547.001, T1021.002]
techniques_ics: []
platforms: [windows]
sectors: [cross-sector]
category: malware-re
---

# SUOMIRAT: a Rust backdoor delivered by ClickFix through KongTuke, hidden behind a signed Embarcadero binary, with an operator-triggered worm

## TL;DR

Elastic Security Labs (Daniel Stepanic and Jia Yu Chan, 2026-12-18; The Hacker News the same day) describes SUOMIRAT, a Rust backdoor tracked as REF1732. Compromised WordPress sites show a ClickFix lure served by the KongTuke traffic distribution system; the victim pastes a command into the Run dialog, which fetches a bootstrap script, a renamed signed Embarcadero executable (`vclreg.exe`) and an encrypted module. The loader decrypts the agent and maps it by hand, so the Windows loader never sees it. The family is an evolution of a sample Unit 42 reported in August 2026 and adds a worm module that only the operator can trigger, a persistence framework and a Node.js monitor aimed at NodeSnake and InterlockRAT. Elastic sinkholed three generated domains and saw beacons from 170 IP addresses in 10 countries (US 79%, Canada 14%) over two weeks.

## Attribution and confidence

- **Cluster:** REF1732 is Elastic's label; no actor, country or motive is named. Elastic notes a possible link to MINTSLOADER from one sandbox run but says the families should be tracked separately.
- **Vendor / dates:** Elastic Security Labs 2026-12-18; The Hacker News 2026-12-18; predecessor: Unit 42, August 2026.
- **Confidence:** high for file names, paths, domains and hashes as published; high (Elastic) that the Node.js module targets NodeSnake and InterlockRAT; the worm is operator-triggered and was **not** seen in telemetry.

| Overlap | Observation | Weight |
|---|---|---|
| August 2026 Unit 42 sample | Shared `SUOMI_` environment variables, the `suomi_com_guard_` mutex prefix and `/agent/v2/handshake`; earlier host was a signed Firefox binary loading `mozglue.dll` | Same family, high |
| MINTSLOADER | Seen in one sandbox run | Not linked; track separately |
| Repo genealogy | ClickFix with a macOS branch: RandApp (2026-12-21) and LawfulRAT; no earlier SUOMIRAT case | Context only |

## Kill chain — summary table

| Stage | MITRE | Detail |
|---|---|---|
| Compromised site shows a lure | T1189 | WordPress implants poll `glegchner[.]com/ads.php` for the URL of the current KongTuke JavaScript loader. |
| Paste and run | T1204.004, T1059.003 | The Run-dialog command uses `curl.exe`, `bitsadmin` or `cmd /v /c` to fetch a bootstrap script from `/ue/c/<id>`. |
| Host and module downloaded | T1105 | `/ue/x/<id>` saves `vclreg.exe`; `/ue/b/<id>` saves `vclx370.dat` or `vclx370.bpl` in `%APPDATA%\Microsoft\Windows\Themes\`. |
| Loader runs the agent | T1574.002, T1027, T1620 | `vclreg.exe -q` calls `DllRegisterServer` in the module; it decrypts (Speck128/128 CTR), decompresses and maps the Rust agent with `NtCreateSection` and `NtMapViewOfSection`. |
| Persistence | T1547.001 | Persistence framework (`persist_scan`, `persist`, `persist_remove`); fallback `ThemeCache` Run value. |
| Command and control | T1568.002, T1071.001, T1573.002 | DGA in two-day windows; HTTPS with X25519, HKDF-SHA256 and ChaCha20-Poly1305. |
| Operator options | T1021.002 | Worm over SMB; Node.js monitor; browser mode that patches `msedge.exe`. |

![SUOMIRAT kill chain](./kill_chain.svg)

The left lane follows the victim PC from the pasted command to a mapped agent; the right lane shows delivery infrastructure, the generated domains and the operator-only extras. Detection anchors are the Run-dialog download, `vclreg.exe` in the Themes folder, the `ThemeCache` Run value and DNS to the published domains.

## Stage-by-stage detail

### 1. KongTuke and the controller
KongTuke fingerprints each visitor before it shows the ClickFix element. Loader JavaScript is served from external hosts or proxied through a first-party `/asset-cache/fjs` path. The controller `glegchner[.]com/ads.php` returns a Base64-encoded URL, so operators can change the payload host without touching the implants.

### 2. Paste and run
```text
Run dialog -> curl.exe | bitsadmin | cmd /v /c  ->  bootstrap script /ue/c/<id>
/ue/x/<id>  -> vclreg.exe      (signed Embarcadero binary, renamed)
/ue/b/<id>  -> vclx370.dat or vclx370.bpl   (encrypted agent)
```
Elastic's own rules name Run-dialog commands and headless-browser downloads as detection points. The exact pasted command is not given in the sources used here.

### 3. Loader and mapping
Files live in `%APPDATA%\Microsoft\Windows\Themes\`. `vclreg.exe -q` loads the module and calls `DllRegisterServer`. 303 small routines rebuild the ciphertext; Speck128/128 in CTR mode decrypts a 625 KB buffer and a custom LZSS-style routine decompresses it. Environment variables select the role: `SUOMI_AGENT=1` loads the agent directly, `SUOMI_BROWSER=1` patches the `msedge.exe` entry point with a 14-byte jump and maps the module into the browser, `SUOMI_WORKER=1` starts a task subprocess; `SUOMI_H` and `SUOMI_K` hold the C2 host and campaign token. A mutex named `Global\<hash>` is built from `suomi_com_guard_` and the computer name. A debug log `v.txt`, a plaintext config file `t`, `success.txt` and the marker `C:\somedaysomeyear.VON` are left behind.

### 4. Command and control
WinHTTP over HTTPS with proxy, PAC and SOCKS support. Endpoints: `/agent/v2/handshake`, `/beacon`, `/task-ack`, `/result` and `/result-chunk/{start,append,finish}`. Tasks include `cmd`, `powershell`, `exec`, `file`, `screenshot`, `bof` (COFF), `worm`, `sleep` and the persistence tasks. The DGA divides the time by `0x2A300` and produces two domains per window across the previous, current and next windows. Example for 2026-11-30: `cdnhash8202[.]com`, `globalupdate7834[.]net`, `syncjob4080[.]com`, `microrun2689[.]net`, `cdnbox7258[.]com`, `webupdate6281[.]net`.

### 5. Worm and Node.js monitor (operator-triggered)
The `worm` task finds neighbours from adapters and ARP, probes TCP 445, lists shares (skipping `IPC$`, `ADMIN$`, `PRINT$`, `FAX$`, `SMS*$`), copies files to `\\host\C$\Users\*\AppData\Roaming\Microsoft\Windows\Themes\` and writes `ThemeCache.cmd` into Startup. It also injects marker blocks (`vclimg370` / `vclimg370-end`) into script files under about 1 MB. Separately, the agent watches `node.exe` and patches scripts that contain strings such as `websocket`, `encryptdata` or `socks5`; Elastic assesses with high confidence that this targets NodeSnake and InterlockRAT. The six IP addresses inside that watchlist are not C2 and are not blocked by any rule here.

## RE notes

| Component | SHA256 | Lang | Packer | Notes |
|---|---|---|---|---|
| vclimg370.bpl (4 samples) | see `iocs.csv` | Rust agent, loader in native code | custom encrypt and compress | Browser mode and worm staging |
| KongTuke JS loader | 8b2658a4...f3418ce | JavaScript | none stated | Fetches the lure |
| Host vclreg.exe | not published | not stated (legitimate signed Embarcadero binary) | none | Legitimate signature; renamed |

Anti-analysis: virtual-machine product strings are checked (for example `vmware`, `qemu`, `vbox`, `hyper-v`, `amazon ec2`); `sleep` uses a memory-obfuscating sleep style. The agent is encrypted on disk, so static rules usually see only the loader.

## Detection strategy

### Telemetry that matters
- Windows process creation with command line (Sysmon EID 1 or Security 4688): parent `explorer.exe` for Run-dialog commands.
- Sysmon EID 11, 13, 22: files in the Themes folder, Run values, DNS queries.
- Defender XDR `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceRegistryEvents`, `DeviceNetworkEvents`.
- Proxy and DNS logs for the delivery and generated domains; TLS inspection if available for the `/ue/` routes.

### Detection coverage

| Engine | File | Logic |
|---|---|---|
| Sigma | [01](./sigma/01_suomirat_clickfix_run_dialog_bootstrap_curl_bitsadmin_cmd.yml) | Run-dialog download command (medium) |
| Sigma | [02](./sigma/02_suomirat_vclreg_host_binary_in_themes_folder.yml) | `vclreg.exe` in the Themes folder |
| Sigma | [03](./sigma/03_suomirat_payload_and_marker_files.yml) | Payload and marker files |
| Sigma | [04](./sigma/04_suomirat_themecache_run_value_and_node_monitor_artifacts.yml) | `ThemeCache` Run value and Node.js log (Sysmon source) |
| Sigma | [05](./sigma/05_suomirat_c2_and_delivery_domain_dns.yml) | DNS for published domains |
| KQL | [k1](./kql/k1_suomirat_network_dns_and_delivery_domains.kql) | Domains and `vclreg.exe` network |
| KQL | [k2](./kql/k2_suomirat_clickfix_run_dialog_and_bootstrap.kql) | Run-dialog commands |
| KQL | [k3](./kql/k3_suomirat_files_persistence_and_mutex_hunt.kql) | Files, persistence, and a DGA-shape hunt (two queries, noisy) |
| YARA | [suomirat_loader_and_artifacts.yar](./yara/suomirat_loader_and_artifacts.yar) | 3 rules: PE strings, five hashes, script markers |
| Suricata | [suomirat_clickfix_kongtuke_network_2026.rules](./suricata/suomirat_clickfix_kongtuke_network_2026.rules) | 8 sids 3185100001-3185100008 |

Rules were syntax-checked, and YARA was compiled and tested on synthetic strings; nothing has run on live traffic or a real sample. Suricata was not loaded in a test engine.

### Threat hunting hypotheses
- **H1:** a user pasted a command that downloaded `vclreg.exe`: [peak_h1](./hunts/peak_h1_clickfix_run_dialog_to_vclreg_chain.md).
- **H2:** persistence under the Themes folder and the `ThemeCache` Run value: [peak_h2](./hunts/peak_h2_themes_folder_persistence_and_run_value.md).
- **H3:** beacons to generated domains and SMB staging to the Themes folder of other hosts: [peak_h3](./hunts/peak_h3_dga_beacons_and_worm_smb_staging.md).

## Incident response playbook

### First 60 minutes (triage)
1. Search endpoint telemetry for `vclreg.exe`, `vclx370.*` and `ThemeCache` on every host.
2. Search DNS and proxy logs for the domains in `iocs.csv` and for names of the shape `word + 4 digits` on `.com` or `.net`.
3. For each hit, find the browser visit and the Run-dialog command in the minutes before the first download.
4. Check other hosts for writes to `\\host\C$\Users\*\AppData\Roaming\Microsoft\Windows\Themes\` (worm staging).
5. Isolate confirmed hosts; keep memory before any restart; check whether `node.exe` is present (Node.js monitor).

### Artifacts to collect

| Artifact | Path | Tool | Why |
|---|---|---|---|
| Themes folder | `%APPDATA%\Microsoft\Windows\Themes\` | KAPE / Velociraptor | Host binary, payloads, `t`, `v.txt` |
| Browser profile folder | `%LOCALAPPDATA%\Microsoft\Windows\Explorer\b0` | KAPE | Node.js log, browser mode |
| Run keys | NTUSER.DAT and SOFTWARE | RECmd | `ThemeCache` and other persistence |
| Process memory | running `vclreg.exe` or `msedge.exe` | WinPmem / EDR | The agent is decrypted only in memory |
| RunMRU and PowerShell logs | `HKCU\...\Explorer\RunMRU` | RECmd | The pasted command |
| DNS and proxy logs | resolver, proxy | SIEM | Domain list and DGA |

### IR queries and commands
```powershell
# Author: Jarmi
Get-ChildItem "$env:APPDATA\Microsoft\Windows\Themes" -Force -ErrorAction SilentlyContinue | Select Name, Length, LastWriteTime
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' | Select ThemeCache
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU'
Test-Path 'C:\somedaysomeyear.VON'
```

### Containment, eradication, recovery
- **Exit criteria:** no `vclreg.exe` or `vclx370.*` anywhere, no DNS to listed or DGA-shaped domains for 14 days, persistence locations clean on every host the worm could reach.
- **Do NOT** reboot before memory capture. **Do NOT** alert on the six watchlist IPs as C2.
- Rebuild a host if the agent ran; rotate credentials and tokens the user could reach; check the WordPress sites you own for KongTuke JavaScript.

### Recovery validation
Re-run k1 to k3 for 14 days; confirm Run, RunOnce, Winlogon, scheduled tasks, Startup and Group Policy script locations are clean; confirm no scripts carry the `vclimg370` marker pair.

## IOCs

Top rows (full list in [iocs.csv](./iocs.csv)). Generated domains change every two days; re-validate before use.

| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| domain | glegchner[.]com | Controller `/ads.php` | high | Elastic 2026-12-18 |
| domain | syncservice9638[.]com | Delivery | high | Elastic 2026-12-18 |
| domain | cdnbox7258[.]com | Delivery and C2 | high | Elastic 2026-12-18 |
| domain | linktrust1611[.]com | Delivery | high | Elastic 2026-12-18 |
| domain | syncjob4080[.]com | Delivery and C2 | high | Elastic 2026-12-18 |
| domain | webupdate6281[.]net | C2 | high | Elastic 2026-12-18 |
| domain | authmail8781[.]net | C2 | high | Elastic 2026-12-18 |
| sha256 | 2e6d1fbb...9862b48f | vclimg370.bpl | high | Elastic 2026-12-18 |
| sha256 | 8b2658a4...f3418ce | KongTuke JS loader | high | Elastic 2026-12-18 |
| path | ...\Windows\Themes\vclreg.exe | Renamed signed host | high | Elastic 2026-12-18 |
| path | ...\Windows\Themes\vclx370.dat | Encrypted agent | high | Elastic 2026-12-18 |
| regkey | Run\ThemeCache | Fallback persistence | medium | Elastic 2026-12-18 |
| path | C:\somedaysomeyear.VON | Marker | medium | Elastic 2026-12-18 |
| string | /agent/v2/handshake | C2 handshake | medium | Elastic 2026-12-18 |
| note | Node.js watchlist IPs | Not C2, do not block | high | Elastic 2026-12-18 |

No CVE is involved, so there is no `kev.md`.

## Secondary findings

- **Coinbase Christmas Day exploit (2026-12-25):** Coinbase said a deposit-processing bug was exploited to take a "small amount" of corporate cash, with customer funds unaffected and the bug fixed. On-chain trackers estimated $80 to 86 million in withdrawals, which Coinbase did not confirm; no technical write-up has been published. At least 13 crypto projects were hit over three days (Cointelegraph).
- **LeaderboardCoup (JFrog, 2026-12-21 to 24):** more than 8,000 malicious "top rated" skills on skills.sh delivered a Windows infostealer; later builds added a Linux and macOS beacon. JFrog saw no new skills by 2026-12-24.
- **Rekoobe (Securelist 2026-12-18):** Kaspersky reported a new Linux Rekoobe variant found during incident response (headline only).

## Pedagogical anchors

- ClickFix moves the execution decision to the victim, so the first detection is the command in the Run dialog, not the malware.
- A signed host binary plus an encrypted module means the file on disk proves little; watch the folder, the persistence and the network.
- Operator-triggered capabilities (the worm) exist in the code long before they appear in telemetry; hunt for the staging, not only the infection.
- Generated domains turn blocklists into a race; detect the shape and the new-domain pattern, then block by DNS policy.
- A watchlist inside malware is intelligence about its goals, not an indicator list.

## What's in this folder

| File | Purpose | Link |
|---|---|---|
| README.md | This case write-up. | [README.md](./README.md) |
| kill_chain.svg | Kill-chain diagram. | [kill_chain.svg](./kill_chain.svg) |
| sigma/ | Five Sigma rules. | [sigma/](./sigma/) |
| kql/ | Three KQL files. | [kql/](./kql/) |
| yara/ | One YARA file, three rules. | [yara/](./yara/) |
| suricata/ | One rules file, eight sids. | [suricata/](./suricata/) |
| hunts/ | Three PEAK hunts. | [hunts/](./hunts/) |
| iocs.csv | Full indicator list. | [iocs.csv](./iocs.csv) |

## Sources

- [Elastic Security Labs: SUOMIRAT, the Rust backdoor distributed via KongTuke with worm capabilities](https://elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke)
- [The Hacker News: New Rust-based SUOMIRAT backdoor with worming capabilities](https://thehackernews.com/2026/12/new-rust-based-suomirat-backdoor-with.html)
- [Cointelegraph: Coinbase confirms exploit on Christmas](https://cointelegraph.com/news/coinbase-christmas-day-exploit-user-funds-safe)
- [JFrog: LeaderboardCoup skills.sh campaign](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)
