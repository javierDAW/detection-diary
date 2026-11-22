---
date: 2026-11-22
title: "Cairn: Chinese-nexus operator uses autonomous AI agents to find and exploit a MONAI Label zero-day (path traversal to sitecustomize.py root shell)"
clusters: ["Unnamed China-nexus operator (Cairn framework)"]
cluster_country: "China-nexus (moderate confidence, Amazon)"
techniques_enterprise: [T1595.002, T1593, T1190, T1546.018, T1059.006, T1105, T1090, T1110, T1078]
techniques_ics: []
platforms: [linux, cloud-multi]
sectors: [education, healthcare, research]
category: other
---

# Cairn: Chinese-nexus operator uses autonomous AI agents to find and exploit a MONAI Label zero-day

## TL;DR

Amazon Threat Intelligence reported on 2026-11-20 that a Chinese-nexus operator pointed the open-source autonomous pentest framework Cairn at East Asian university servers in a roughly 48-hour campaign starting 2026-09-08, and that its AI agents found a path-traversal zero-day in MONAI Label (a medical-imaging labelling and training server, 0.8.5 and earlier, default no-login setup) and turned it into a root shell. About 11 minutes passed between mapping the API and arbitrary file write; the shell came by writing a Python reverse shell to `sitecustomize.py` and triggering a training job. Amazon found the operator's own Cairn server exposed without authentication on 2026-09-10, which is how the activity was reconstructed. The same agents failed against Redis, Qdrant and SSH credential sprays. It matters today because a source fix exists (merged 2026-10-19) but no released MONAI Label package contains it, and the case shows AI agents doing exploit discovery without a human choosing each step.

## Attribution and confidence

- **Cluster:** no group name. Amazon calls the operator Chinese-nexus.
- **Vendor and date:** Amazon Threat Intelligence (AWS Security Blog, CJ Moses, 2026-11-20); The Hacker News 2026-11-21 (secondary; contributes version range, CVE and fix status).
- **Confidence:** attribution **medium** (Simplified Chinese prompts, China Standard Time timestamps, university targets likely of strategic interest); mechanics **medium** (reconstructed by Amazon from the operator's exposed panel, not independently confirmed).

| Attribute | Observation |
|---|---|
| Framework | Cairn, open-source autonomous pentest framework, multiple cooperating AI agents; built as a defender research engine |
| Targets | University IPs in East Asia outside mainland China; medical-imaging server of one university; a second university network reached via a proxy (unconfirmed compromise) |
| Infrastructure | Two IPs in Amazon records dated 2026-09-08 to 2026-09-10; no domains, hashes or user agents published |
| Source conflict | AWS says maintainers "released a fix"; THN says it is merged in source only and no package is fixed. This repo follows THN (treat packaged releases as unpatched) |

**Genealogy in this repo:** [2026-11-18 ARTEX](../2026-11-18_ARTEX-AI-Pentest-Agents-LiteLLM-Dify-Langflow-RAGFlow-API-Key-Pooling-Amazon-MadPot/README.md) was the first Amazon case on AI pentest agents (LiteLLM, Dify, Langflow, RAGFlow, API key pooling). A separate financially motivated actor using Cairn against online retailers is mentioned by Amazon (citing Gambit Security) and was not read here. No link between the two operators is claimed.

## Kill chain — summary table

| Stage | MITRE | Detail |
|---|---|---|
| 1. Goal and targets | T1595.002, T1593 | Operator supplies IPs and a plain-language goal (obtain shell access); agents plan and adapt |
| 2. Path traversal | T1190 | MONAI Label upload code writes a caller-supplied file identifier outside the storage folder; about 11 min to arbitrary file write |
| 3. Startup file | T1546.018, T1059.006 | Python reverse shell written to `sitecustomize.py` |
| 4. Trigger and root | T1059.006, T1105 | Training API call spawns a Python process that imports the payload; root shell (later session per THN) |
| 5. Lateral reach | T1090 | Proxy into a second university network with the same software; compromise unconfirmed |
| 6. Failed attempts | T1110, T1190 | Redis, Log4Shell, Qdrant SSRF, SSH and portal credential sprays: no success |

![Cairn MONAI Label kill chain](./kill_chain.svg)

The single lane runs from the operator's goal to the shell and then to the parts that failed; red boxes are the traversal, the startup-file write and the trigger. Detection anchors are the upload request (low confidence, endpoint unpublished), the `sitecustomize.py` write, the process lineage under the MONAI Label server and agent-shaped request cadence.

## Stage-by-stage detail

### 1. Operator goal and targets

Amazon found the operator's Cairn instance on 2026-09-10, reachable without authentication, exposing project configuration, actor prompts and AI output. The operator gave Cairn target IPs and variants of the goal "obtain shell access"; prompts were in Simplified Chinese and script timestamps used China Standard Time. The agents planned, ran and adapted tools without the operator picking each step (THN states the operator chose targets and goal while the agents chose methods). MITRE: T1595.002, T1593.

```text
142.4.98.145   142.4.107.34     (in Amazon records dated 2026-09-08 to 2026-09-10; role not stated)
```

### 2. Path traversal in MONAI Label

MONAI Label (distinct from the broader MONAI framework) versions 0.8.5 and earlier in the default setup need no login. Per THN the upload and storage code appends a caller-supplied file identifier to the storage folder and writes without checking that the result stays inside it, so writes happen as the server's service account. The advisory is GHSA-qc22-rmgc-vg94; THN cites CVE-2026-133968 (CVSS 9.8) while AWS gives no CVE. Amazon says the agents found an upload endpoint with a filename parameter, tested it for path traversal and reached arbitrary file write about 11 minutes after starting to map the application's API. The exact endpoint path and parameter name are not published. MITRE: T1190.

### 3. sitecustomize.py reverse shell

In a later session the agents wrote a Python reverse-shell payload into `sitecustomize.py`, a module Python imports automatically at interpreter startup. The full path and the payload are not published; detections here cover the standard Python library locations. MITRE: T1546.018, T1059.006.

### 4. Training trigger and root shell

The agents called a training API endpoint, which spawned a new Python process; the process imported the planted file and connected back as root. THN notes the root shell came after, not inside, the first 11 minutes. The endpoint name is not published. MITRE: T1059.006, T1105.

### 5. Second university

The operator later gave the agents a proxy into a second university network running the same software. Amazon infers the zero-day was used there; THN says Amazon has not confirmed the compromise. Affected non-AWS organisations were notified through a government partner. MITRE: T1090.

### 6. Failed attempts (useful for detection)

Redis without authentication at a university: about 16 hours and 148 sequential actions (replication abuse for code loading, scripting-sandbox escape, config writes, memory corruption), no success. A Log4Shell injection attempt against another service on that host. SSRF through a co-located Qdrant instance to map the internal Docker topology, then credential sprays against PostgreSQL, SSH and other services. On a GPU server: about 80 usernames built from public university sources and more than 30,000 credential combinations against SSH, an admin dashboard, network storage, a VPN and the campus portal, with no login found. MITRE: T1110, T1190, T1078.

## Detection strategy

### Telemetry that matters

- **Hosts running MONAI Label (and other Python ML servers):** file events for Python startup files, process lineage (`monailabel` parent, Python children), outbound connections, listening services.
- **Reverse proxy or web server logs:** request URIs and query strings; multipart filenames normally sit in the body and are not logged, so body inspection (WAF, Suricata) is needed.
- **Network:** flows to the two Amazon IPs, bursts of sequential requests from one source, Redis, Qdrant and SSH spray patterns.

### Detection coverage

| Engine | File | Logic |
|---|---|---|
| Sigma | [01_python_sitecustomize_usercustomize_written_by_non_package_manager.yml](./sigma/01_python_sitecustomize_usercustomize_written_by_non_package_manager.yml) | startup-module write by a non-package-manager process (medium) |
| Sigma | [02_monai_label_server_spawning_shell_or_network_tool.yml](./sigma/02_monai_label_server_spawning_shell_or_network_tool.yml) | shell or network tool under a `monailabel` parent (medium) |
| Sigma | [03_webserver_upload_request_with_path_traversal_sequence.yml](./sigma/03_webserver_upload_request_with_path_traversal_sequence.yml) | traversal sequences in the URI (low; endpoint unknown) |
| Sigma | [04_network_connection_to_cairn_campaign_ips.yml](./sigma/04_network_connection_to_cairn_campaign_ips.yml) | the two IPs (role unstated; re-validate) |
| KQL | [k1](./kql/k1_python_startup_file_writes_with_lineage.kql) | startup-file writes with lineage |
| KQL | [k2](./kql/k2_monai_label_python_lineage_reverse_shell_children.kql) | reverse-shell-like children under MONAI Label lineage |
| KQL | [k3](./kql/k3_cairn_ips_and_agent_shaped_traffic_to_monai_label.kql) | IP hits and burst cadence (threshold of 30 per minute is a tunable choice, not from the sources) |
| YARA | [cairn_monai_python_startup_payloads.yar](./yara/cairn_monai_python_startup_payloads.yar) | two low-confidence generic Python startup payload shapes |
| Suricata | [cairn_monai_label.rules](./suricata/cairn_monai_label.rules) | sids 9152001-9152004: traversal in URI and body, the IPs, noisy outbound SYN lead |

Everything is heuristic, written without a sample, a published endpoint or a published payload, and none of it was compiled or run on telemetry.

### Threat hunting hypotheses

- **H1** — which MONAI Label servers exist and are exposed: [peak_h1_monai_label_exposure_inventory.md](./hunts/peak_h1_monai_label_exposure_inventory.md).
- **H2** — startup files and training jobs: [peak_h2_python_startup_files_and_training_jobs.md](./hunts/peak_h2_python_startup_files_and_training_jobs.md).
- **H3** — AI-agent-shaped attack traffic: [peak_h3_ai_agent_shaped_attack_traffic.md](./hunts/peak_h3_ai_agent_shaped_attack_traffic.md).

## Incident response playbook

### First 60 minutes (triage)

1. Inventory MONAI Label instances (pip metadata, listening ports, containers) and note version, authentication setting and exposure.
2. Remove untrusted network access with firewall or routing rules (hidden URLs are not a control) and enable authentication.
3. Search the Python environments of those hosts for `sitecustomize.py`, `usercustomize.py` and `.pth` files not owned by a package.
4. Review recent training jobs and process trees under the server for unexpected Python processes and outbound connections.
5. Check inbound and outbound traffic for the two IPs (dated September; re-validate before blocking).

### Artifacts to collect

| Artifact | Path | Tool | Why |
|---|---|---|---|
| Python startup files | site-packages, dist-packages, venv `lib` | find, sha256sum, package manifest compare | Planted payload |
| Server working and storage folders | MONAI Label app and dataset folders | Copy read-only | Files written by traversal |
| Process and network records | EDR, `ss -tnp`, audit logs | Triage collector | Lineage and reverse shell |
| Proxy and WAF logs | reverse proxy, WAF | Log export | Request cadence and traversal strings |

### IR queries and commands

```bash
# Author: Jarmi
# Unowned startup modules in Python environments (compare against package-manager ownership).
find / \( -name sitecustomize.py -o -name usercustomize.py -o -name '*.pth' \) -path '*-packages*' 2>/dev/null
dpkg -S $(find / -name sitecustomize.py 2>/dev/null) 2>&1 | grep 'no path found'
pip list 2>/dev/null | grep -i monai
ss -tnp | grep -i python
```

Further KQL lives in `kql/k1`-`k3`.

### Containment, eradication, recovery

- **Exit criteria:** no internet path to the server, authentication on, service account non-root with restricted writable folders, no unexplained startup files, build confirmed to include the 2026-10-19 fix before upgrading.
- **Rotate:** credentials and tokens reachable from the host (service account, cloud, storage), as the shell ran as root.
- **Do NOT:** treat a source build as patched without checking for the fix; delete `sitecustomize.py` before preserving it; assume a hidden URL protects an unauthenticated server.

### Recovery validation

Re-run H1 and H2 after 7 days and confirm the training-job and startup-file baselines hold.

## IOCs

Full list in [iocs.csv](./iocs.csv). Amazon published only two IP addresses; no domains, hashes or user agents.

| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| ipv4 | 142.4.98.145 | Cairn campaign infrastructure, records 2026-09-08 to 2026-09-10 | medium | Amazon Threat Intelligence |
| ipv4 | 142.4.107.34 | Same | medium | Amazon Threat Intelligence |
| path | sitecustomize.py | Payload location (standard module name) | medium | Amazon; THN |
| cve | CVE-2026-133968 | MONAI Label path traversal (THN; AWS gives no CVE) | medium | The Hacker News |
| string | GHSA-qc22-rmgc-vg94 | Advisory ID | high | Amazon; THN |

**KEV:** no source mentions CISA KEV status; see [kev.md](./kev.md) (analyst note: the cached catalog predates this case, so absence from KEV does not mean no exploitation, and Amazon confirms in-the-wild use).

## Secondary findings

- **Cairn against retailers:** Amazon cites Gambit Security describing a separate financially motivated actor using Cairn against online retailers; the report was not read, so scope is unknown.
- **Signal and OS AI agents (2026-11-21):** Signal blocks screenshots by default against OS-level AI agents on iOS and Android and says it cannot protect macOS; read only through a headline-level briefing, not the primary post.
- **Fix gap:** the fix being merged in source on 2026-10-19 while no package is released leaves pip-installed deployments exposed for a month by THN's reading.

## Pedagogical anchors

- AI agents did not invent a new class of bug: they found a plain path traversal fast because the target had no authentication; reducing the attack surface still beats detecting the agent.
- Python executes `sitecustomize.py` and `.pth` files at startup, so any arbitrary-file-write bug in a Python service is a code-execution bug if the interpreter's library folders are writable.
- Failed attempts are detection gold: hundreds of sequential Redis, Qdrant and SSH actions in hours have a cadence that humans rarely produce.
- Defender research frameworks are dual-use; the operator's own unauthenticated control panel was the intelligence source.

## What's in this folder

| File | Purpose | Link |
|---|---|---|
| README.md | This analysis. | [README.md](./README.md) |
| kill_chain.svg | Single-lane kill chain diagram. | [kill_chain.svg](./kill_chain.svg) |
| iocs.csv | Indicators with context and confidence. | [iocs.csv](./iocs.csv) |
| kev.md | CISA KEV cross-reference for this case's CVEs. | [kev.md](./kev.md) |
| sigma/ | Four atomic Sigma rules. | [sigma](./sigma/) |
| kql/ | Three KQL hunting queries. | [kql](./kql/) |
| yara/ | Two YARA rules. | [yara](./yara/) |
| suricata/ | Four Suricata rules. | [suricata](./suricata/) |
| hunts/ | Three PEAK hunts. | [hunts](./hunts/) |

## Sources

- [AWS Security Blog: Chinese-nexus actors, Cairn AI agents found a zero-day on their own](https://aws.amazon.com/blogs/security/chinese-nexus-actors-cairn-ai-agents-found-a-zero-day-on-their-own/)
- [The Hacker News: Attackers' AI agents found a zero-day in medical-imaging software and gained root access](https://thehackernews.com/2026/11/attackers-ai-agents-found-zero-day-in.html)
- [MONAI Label advisory GHSA-qc22-rmgc-vg94](https://github.com/Project-MONAI/MONAILabel/security/advisories/GHSA-qc22-rmgc-vg94)
- [CVE-2026-133968 record](https://www.cve.org/CVERecord?id=CVE-2026-133968)
- [CSA CISO Daily Briefing 2026-11-21 (secondary, Signal item)](https://labs.cloudsecurityalliance.org/research/alt-ciso-briefing-2026-11-21/)
