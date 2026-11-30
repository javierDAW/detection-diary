---
date: 2026-11-30
title: "PolinRider: North Korea-linked worm poisons 7,600+ GitHub repositories and resolves its C2 from an Ethereum dead drop"
clusters: ["PolinRider (North Korea-linked, Contagious Interview sub-cluster)"]
cluster_country: "North Korea (DPRK) nexus"
techniques_enterprise: [T1195.001, T1195.002, T1059.007, T1059.006, T1102.001, T1204.002, T1566.002, T1553.002, T1070]
techniques_ics: []
platforms: [supply-chain, windows, linux, macos]
sectors: [technology, finance, crypto, software-development]
category: supply-chain
---

# PolinRider: North Korea-linked worm poisons 7,600+ GitHub repositories and resolves its C2 from an Ethereum dead drop

## TL;DR
On 2026-11-26 The Hacker News and Aviatrix summarised research from Apiiro, SafeDep, StepSecurity and OpenSourceMalware on PolinRider, a North Korea-linked campaign that hides a small loader inside developer repositories. Apiiro counts 7,609 poisoned repositories across 2,330 accounts, 2,040 of them pushed between 2026-10-27 and 2026-11-06, by rewriting commits with stolen GitHub access while keeping the original author, message and date. The loader reads an Ethereum transaction (EtherHiding) to learn a C2 IP address, then fetches two JavaScript stages (`/0x/cls`, `/0x/ls`) that, per Apiiro, behave like a remote-access tool that skips CI machines. The exact payload was not captured live, no hashes were published, and the campaign matters today because the infection point is the developer's own repository, build, test run or editor.

## Attribution and confidence
- **Cluster:** PolinRider, linked to North Korean actors. OpenSourceMalware assesses it as a sub-cluster running in parallel with Contagious Interview, which supplies the social-engineering entry (fake recruiters, fake take-home tests) while PolinRider abuses the resulting access to modify repositories. Unit 42 (quoted by The Hacker News) says North Korean state actors use open-source registries as a primary initial-access vector.
- **Vendor / date:** The Hacker News (Ravie Lakshmanan) and Aviatrix, 2026-11-26, citing SafeDep, Apiiro (Shmulik Cohen), StepSecurity, OpenSourceMalware, Sonatype, OX Security and JFrog. Confidence in the technical description of the loader and dead drop: **medium-high**. Confidence in the DPRK attribution: **medium** (vendor assessment, no hedged-away signal, no public technical proof such as shared code with a named malware family beyond the Contagious Interview overlap). Confidence in the payload description: **low** (not captured).

| Item | Source A | Source B | Note |
|---|---|---|---|
| Stealer behaviour | Aviatrix: payload harvests secrets, cookies and wallet data | The Hacker News: payload "precise nature remains undetermined"; Apiiro calls `/0x/cls` probably a RAT | This README follows the cautious reading; earlier waves installed a stealer |
| Attribution strength | Aviatrix: "state-sponsored" | The Hacker News: "linked", "assessed" | Hedged wording kept |
| Repository count | Apiiro: 7,609 repos / 2,330 accounts (all variants) | SafeDep: 375 repos / 260 accounts (Python loader only) | Different scopes, not a contradiction |
| Downtime estimate | Aviatrix: 14 days | none | Unsourced, not used |

**Genealogy with previous repo cases:** the 2026-10-22 GhostAction stage-2 case (fake `.woff2` font, VS Code `folderOpen`) shares naming and technique overlap with PolinRider and is tracked under a separate unattributed cluster; the 2026-11-01 Binance hot-wallet drain (TraderTraitor, DPRK) is the financial end of the same ecosystem; the 2026-11-27 PavinLoader case carried PolinRider only as a headline.

## Kill chain — summary table
| Stage | MITRE | Detail |
|---|---|---|
| 1. Lure and access | T1566.002, T1204.002 | Fake recruiters (BlockNovas, AccuraSoftHire, HuntRole), ClickFix, sideloaded VS Code / Chrome extensions, hijacked maintainers |
| 2. Repository poisoning | T1195.001, T1195.002, T1070 | Stolen GitHub access rewrites already-pushed commits; payload folded into the tip commit; force-push |
| 3. Loader trigger | T1059.006, T1059.007 | Python import (`conftest.py` / utils), `npm run build`, test config load, or opening the folder in VS Code |
| 4. Dead-drop C2 resolution | T1102.001 | Loader reads an Ethereum transaction; destination wallet bytes encode the C2 IP |
| 5. Stage download and run | T1059.007 | `/0x/cls` (twice) and `/0x/ls` from the C2 over 443; `node -i` detached process |
| 6. Persistence and spread | T1546, T1555 | Hooks in VS Code, Cursor, Discord and GitHub Desktop; stolen tokens re-poison the victim's other repos |

![PolinRider kill chain](./kill_chain.svg)

The left lane follows the developer side: lure, poisoned repository, trigger and the persistent process; the right lane follows the operator side: stolen access, forced commits, the Ethereum dead drop and the C2 stage server. Red boxes are the loader trigger and the dead-drop lookup. Detection anchors are the `node -i` spawn from a build, test or editor process, the RPC lookup followed by a raw-IP 443 connection, and rewritten commits whose author date predates the force-push.

## Stage-by-stage detail
### 1. Lure and access
Delivery channels reported by The Hacker News: fake recruitment portals BlockNovas, AccuraSoftHire (accurasofthire[.]com) and HuntRole (huntrole[.]org), phishing, malicious packages published from hijacked maintainer accounts, fake font files, VS Code auto-run tasks, history rewriting and stolen GitHub tokens used to force-push. StepSecurity describes the AccuraSoftHire flow: a fake "camera check" fails until a "driver" is installed with a one-line `curl` command; the Windows installer fetches a script that installs Node.js if missing, downloads a JavaScript payload, runs it in the background and deletes itself; macOS and Linux versions reportedly do the same. ClickFix-style lures and Chrome extension sideloading in developer mode also appear. MITRE T1566.002, T1204.002.

### 2. Repository poisoning
Per Apiiro, the worm uses stolen GitHub access to rewrite commits a developer already made, preserving original author, message and date, and force-pushes with the developer's own credentials. OpenSourceMalware says the propagation script rolls back the clock and folds the payload into the tip commit. A pull-request variant pushed a payload to a branch for 30-40 minutes and force-pushed it away so the final diff looked clean (an AsyncAPI maintainer, quoted by The Hacker News); account `Eternity0207` opened 200+ PRs and was suspended. Named victims: Neutralinojs, InstaWP Connect, fxhash. MITRE T1195.001, T1195.002, T1070.

### 3. Loader trigger
SafeDep describes a 58-line Python loader placed "in a small utils package or in `conftest.py`"; Apiiro reports a loader hidden after hundreds of spaces in a build config. Triggers: Python import, `npm run build` (AsyncAPI Generator), loading the test configuration (Open Food Facts) or merely opening the folder in VS Code (CircuitVerse). The 2025 npm sample (nine `itsa-*` packages, May 2025, OpenSourceMalware) carried the payload but not the spread behaviour; spread appeared in four windows between January and July 2026. MITRE T1059.006, T1059.007.

### 4. Dead-drop C2 resolution (EtherHiding)
```text
1. read latest transaction sent by wallet 0xa322E5f3D311D3080e6f0121063e9aDC2490Ef1a
2. take its destination wallet 0x67B38e9b67B38E9b68656c6C6f6970626f742121
3. first 8 hex chars 67B38e9b -> 103.179.142.155 ; last 12 bytes = ASCII "helloipbot!!"
4. GET https://<ip>/0x/cls and /0x/ls over 443
later variant: 0x3b15... -> 0x1eEf0849... -> destination 0x5F87b554... -> 95.135.181.84
```
Six C2 IPs were seen over time (see IOCs). The address changes whenever the operator sends a new transaction, so blocking an IP is short-lived; the structure is what lasts. MITRE T1102.001.

### 5. Stage download and execution
`/0x/cls` runs twice (eval in the build process and again in a new process); `/0x/ls` runs only in a new process and survives the end of the build. The loader uses `node -i` (detached interactive Node.js). Apiiro believes `/0x/cls` is a RAT that skips CI machines, runs operator JavaScript and shell commands, reads the clipboard and uploads files. Related families mentioned by the sources: JADESNOW (JavaScript downloader), InvisibleFerret (Python backdoor), a Socket.IO RAT. MITRE T1059.007.

### 6. Persistence and spread
Apiiro says the implant plants itself in VS Code, Cursor, Discord and GitHub Desktop so it restarts with them; the loader scans GitHub Desktop, Cursor, VS Code and Google Antigravity. No registry key, service or file path was published. Stolen GitHub tokens feed stage 2 again, which is how the count grew to 7,609 repositories. MITRE T1546, T1555.

## Detection strategy
### Telemetry that matters
- Process creation (Sysmon EID 1, Defender `DeviceProcessEvents`): `node -i` or `node --interactive` whose parent chain contains npm, python/pytest, Code or Cursor.
- Network (Sysmon EID 3, `DeviceNetworkEvents`, proxy/TLS inspection): outbound 443 to a bare IP shortly after a lookup to a public Ethereum JSON-RPC host; URIs ending `/0x/cls` or `/0x/ls`.
- File and git telemetry: writes by node/python into VS Code, Cursor, Discord or GitHub Desktop folders; `git reflog` and server-side push events showing force-pushes that rewrite older commits; build configs with 200+ consecutive spaces.
- DNS: lookups of the two fake-recruiter domains.

### Detection coverage
| Engine | File | Logic |
|---|---|---|
| Sigma | [sigma/01_node_interactive_spawned_by_build_test_or_ide.yml](./sigma/01_node_interactive_spawned_by_build_test_or_ide.yml) | `node -i` spawned by npm, python, Code or Cursor |
| Sigma | [sigma/02_network_connection_polinrider_c2_ips.yml](./sigma/02_network_connection_polinrider_c2_ips.yml) | Six published C2 IPs on 443 |
| Sigma | [sigma/03_proxy_polinrider_stage_uri.yml](./sigma/03_proxy_polinrider_stage_uri.yml) | `/0x/cls` or `/0x/ls` on a bare-IP host |
| Sigma | [sigma/04_dns_query_polinrider_fake_recruiter_domains.yml](./sigma/04_dns_query_polinrider_fake_recruiter_domains.yml) | Lookups of the fake-recruiter domains |
| KQL | [kql/k1_node_interactive_from_build_test_ide.kql](./kql/k1_node_interactive_from_build_test_ide.kql) | `node -i` labelled by trigger |
| KQL | [kql/k2_eth_rpc_lookup_then_new_ip_443.kql](./kql/k2_eth_rpc_lookup_then_new_ip_443.kql) | RPC lookup followed by raw-IP 443 connection (confidence low until RPC hosts are filled in) |
| KQL | [kql/k3_app_restart_persistence_and_lure_artifacts.kql](./kql/k3_app_restart_persistence_and_lure_artifacts.kql) | App-folder writes, fake font names, `huntrole.assessment-tool` |
| YARA | [yara/polinrider_generic.yar](./yara/polinrider_generic.yar) | Loader with published wallets/marker; padded build-config injection |
| Suricata | [suricata/polinrider_c2_ethereum_deaddrop.rules](./suricata/polinrider_c2_ethereum_deaddrop.rules) | Sids 9300001-9300004: C2 IPs, stage URIs, RPC lookup, marker (HTTP rules need decrypted traffic) |

### Threat hunting hypotheses
- **H1** — commits already pushed were rewritten and force-pushed, and a build config hides code after hundreds of spaces: [hunts/peak_h1_git_history_rewrite_and_padded_build_config.md](./hunts/peak_h1_git_history_rewrite_and_padded_build_config.md).
- **H2** — a developer or CI host looked up an Ethereum transaction, then opened 443 to a new IP and spawned a detached `node -i`: [hunts/peak_h2_eth_rpc_dead_drop_then_node_detached.md](./hunts/peak_h2_eth_rpc_dead_drop_then_node_detached.md).
- **H3** — editor or chat apps carry a restart hook, or a candidate ran a fake-recruiter lure: [hunts/peak_h3_app_restart_persistence_and_fake_recruiter_lures.md](./hunts/peak_h3_app_restart_persistence_and_fake_recruiter_lures.md).

## Incident response playbook
### First 60 minutes (triage)
1. Identify the developer host(s) and repositories in scope; do not delete anything yet.
2. Isolate suspect developer hosts from the network but keep them powered on; capture running `node` processes and their parents.
3. Revoke and rotate GitHub personal access tokens, SSH keys and OAuth app grants for the affected users; review GitHub audit log for force-pushes and new tokens.
4. Check whether the poisoned repository was built or run on CI; if the implant skips CI (per Apiiro) the signal may be absent there, so still rotate CI secrets exposed to that repository.
5. Block the six C2 IPs and the two fake-recruiter domains at egress as a stop-gap, knowing the operator rotates.

### Artifacts to collect
| Artifact | Path | Tool | Why |
|---|---|---|---|
| Repository history and reflog | `.git/`, server-side push logs | `git reflog`, `git log --all` | Show rewritten commits and force-push times |
| Build/test config files | `package.json`, `conftest.py`, utils modules, `*.config.*` | grep, YARA | Find the padded loader |
| Node process list and command lines | host memory / EDR | EDR, `ps` | Confirm `node -i` and parent chain |
| VS Code / Cursor / Discord / GitHub Desktop folders | user profile app data | file listing, timestamps | Check restart hooks (exact files not published) |
| Browser/IDE extensions | VS Code extensions folder, Chrome developer-mode extensions | listing | `huntrole.assessment-tool`, sideloaded extensions |
| Proxy / DNS / EDR network logs | SIEM | KQL/Sigma | RPC lookup then raw-IP 443 |

### IR queries and commands
```bash
# Author: Jarmi
# Commits whose author date is much older than the commit being pushed, and force-push traces
git log --all --format='%h %an %ad | %cd | %s' --date=iso | head -50
git reflog --date=iso | head -50
# Lines with 200+ consecutive spaces followed by code in config/test files
grep -RnE ' {200,}\S' --include='*.js' --include='*.py' --include='*.json' --include='*.cjs' --include='*.mjs' . | cut -c1-200
# Published dead-drop markers in a working tree
grep -RniE '68656c6c6f6970626f742121|helloipbot|a322E5f3D311D3080e6f0121063e9aDC2490Ef1a' .
```
```powershell
# Author: Jarmi
Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Select ProcessId,ParentProcessId,CommandLine | Where-Object { $_.CommandLine -match ' -i( |$)|--interactive' }
```

### Containment, eradication, recovery
Exit criteria: no unexplained `node -i` process; all tokens and keys of affected users rotated; poisoned commits identified and the repository history restored from a known-good clone; hooks in VS Code, Cursor, Discord and GitHub Desktop reviewed; CI secrets rotated. Do not simply delete the loader line and push: the same stolen access will rewrite the repository again, and a force-push can destroy the evidence. Do not trust a clean-looking final diff (the PR variant removes its own payload branch).

### Recovery validation
Re-run H1-H3 for 30 days, confirm no outbound 443 to the published IPs or fresh bare IPs after RPC lookups from developer hosts, and diff the repository against a pre-incident mirror.

## IOCs
| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| ipv4 | 103.179.142.155 | C2 decoded from first-variant destination wallet | medium | SafeDep via The Hacker News |
| ipv4 | 95.135.181.84 | C2 decoded from later-variant destination wallet | medium | SafeDep via The Hacker News |
| ipv4 | 95.135.181.151 | C2 serving npm-package waves | medium | SafeDep via The Hacker News |
| ipv4 | 166.88.134.75 | C2 seen over time | medium | SafeDep via The Hacker News |
| ipv4 | 103.179.143.219 | C2 seen over time | medium | SafeDep via The Hacker News |
| ipv4 | 23.27.13.72 | C2 seen over time | medium | SafeDep via The Hacker News |
| string | 0xa322E5f3D311D3080e6f0121063e9aDC2490Ef1a | Dead-drop wallet, first variant | medium | SafeDep via The Hacker News |
| string | 0x1eEf0849EDa15d87f64e51C73C8442Cf3c8bCEF3 | Wallet reused across waves | medium | SafeDep via The Hacker News |
| string | 68656c6c6f6970626f742121 | Marker "helloipbot!!" in destination wallets | high | SafeDep via The Hacker News |
| path | /0x/cls, /0x/ls | Stage URIs | medium | SafeDep, Apiiro via The Hacker News |
| domain | accurasofthire.com | Fake recruiter portal | medium | StepSecurity via The Hacker News |
| domain | huntrole.org | Fake recruiter portal | medium | The Hacker News |
| string | huntrole.assessment-tool | Malicious VS Code extension id | medium | The Hacker News |
| string | Eternity0207 | GitHub account behind 200+ poisoning PRs (suspended) | medium | The Hacker News |
| note | No hashes, no CVEs published; the indicators above decay as the operator rotates the dead drop | Re-validate before treating as live | high | The Hacker News; Aviatrix |

Full list (29 entries): [iocs.csv](./iocs.csv). **KEV:** no CVE is associated with this campaign, so there is no CISA KEV cross-reference.

## Secondary findings
- **Vendor claims diverge on the payload.** Aviatrix states that the payload harvests secrets, cookies and wallet seed phrases; The Hacker News says the payload was not captured and Apiiro calls `/0x/cls` probably a RAT. Treat stealer claims for the current wave as unproven.
- **The technique is older than the victims.** OpenSourceMalware traces nine poisoned `itsa-*` npm packages to May 2025 and blockchain records to February 2025, eight months before the earliest documented victims, which means older lockfiles and caches may already contain the loader.
- **Fake font filenames are a recurring hiding place.** `fa-solid-400.woff2` and `fa-solid-500.woff2` are listed as carriers; the 2026-10-22 GhostAction case used the same disguise.

## Pedagogical anchors
- A clean final diff is not proof of a clean history: force-push rewrites erase the evidence, so protect branches against non-fast-forward pushes and log pushes server-side.
- A blockchain dead drop turns C2 takedown into a cat-and-mouse game; hunt the lookup-then-connect behaviour on developer hosts instead of chasing each IP.
- The developer workstation is the supply chain: tokens, editor extensions and "interview" projects are initial access, so treat unsolicited take-home tests as untrusted code execution.
- Build and test triggers (`npm run build`, pytest, opening a folder) are execution events; sandbox unfamiliar repositories.

## What's in this folder
| File | Purpose | Link |
|---|---|---|
| README.md | This analysis. | [README.md](./README.md) |
| kill_chain.svg | Two-lane kill-chain diagram. | [kill_chain.svg](./kill_chain.svg) |
| iocs.csv | Full indicator list (29 entries). | [iocs.csv](./iocs.csv) |
| sigma/ | Four Sigma rules. | [sigma/](./sigma/) |
| kql/ | Three KQL hunting queries. | [kql/](./kql/) |
| yara/polinrider_generic.yar | Two YARA rules. | [yara/polinrider_generic.yar](./yara/polinrider_generic.yar) |
| suricata/polinrider_c2_ethereum_deaddrop.rules | Four Suricata rules. | [suricata/polinrider_c2_ethereum_deaddrop.rules](./suricata/polinrider_c2_ethereum_deaddrop.rules) |
| hunts/ | Three PEAK hunts. | [hunts/](./hunts/) |

## Sources
- [North Korea-Linked PolinRider Poisons Over 7,600 GitHub Repositories — The Hacker News, 2026-11-26](https://thehackernews.com/2026/11/north-korea-linked-polinrider-poisons.html)
- [PolinRider 2026: North Korea Poisons 7,600 GitHub Repos with NullReceiver Malware — Aviatrix, 2026-11-26](https://aviatrix.ai/threat-research-center/north-korea-polinrider-github-supply-chain-2026-nullreceiver-infostealer/)
- [PolinRider worm and forged GitHub commits — Apiiro](https://apiiro.com/blog/polinrider-north-korea-worm-forged-github-commits)
- [PolinRider Ethereum C2 in GitHub repositories — SafeDep](https://safedep.io/polinrider-ethereum-c2-github-repositories/)
- [PolinRider Python loader and Ethereum calldata — SafeDep](https://safedep.io/blog/polinrider-python-loader-ethereum-calldata)
- [AccuraSoftHire fake interview — StepSecurity](https://www.stepsecurity.io/blog/accurasofthire-fake-interview-developer-machines)
- [PolinRider malware found in 2025 npm packages — OpenSourceMalware](https://opensourcemalware.com/blog/polinrider-malware-found-in-2025-npm-packages)
