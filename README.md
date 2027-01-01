# detection-diary

The back room of **[Devil in the Logs](https://javierdaw.github.io/detection-diary/)**: the rules, the hunts and the full analysis of every case.

**[Read it on the website](https://javierdaw.github.io/detection-diary/)**: each attack explained with an animation, a [game each week](https://javierdaw.github.io/detection-diary/#games), and complete computers to investigate. Start with [the friend who sent a program](https://javierdaw.github.io/detection-diary/lab/pc/2026-09-15.html). Follow the new ones by [RSS](https://javierdaw.github.io/detection-diary/feed.xml).

[![A building at night with one window lit, and the words: take the night shift](docs/preview.png)](https://javierdaw.github.io/detection-diary/)

> Daily detection content — Sigma, KQL, YARA and Suricata — derived from real-world threat intel write-ups. One case per day, MITRE ATT&CK mapped and CISA KEV cross-referenced, with an aggregated IOC feed (CSV + STIX 2.1) and ATT&CK Navigator coverage layers. Sources cited.

[![Sigma](https://img.shields.io/badge/Sigma-rules-blue)](https://github.com/SigmaHQ/sigma)
[![KQL](https://img.shields.io/badge/KQL-Sentinel%20%7C%20Defender%20XDR-0078D4)](https://learn.microsoft.com/en-us/azure/data-explorer/kusto/query/)
[![YARA](https://img.shields.io/badge/YARA-rules-yellow)](https://yara.readthedocs.io/)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK%20mapped-red)](https://attack.mitre.org/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

---

## Gallery

<!-- AUTOGEN:GALLERY:START -->
**192 cases** · **253 actors/clusters** · **448 ATT&CK techniques** · **17 platforms** · **118 sectors** · 2026-04-28 -> 2027-01-01

> Read the cases on the website, with animations and games: **[Devil in the Logs](https://javierdaw.github.io/detection-diary/)** · full list in **[INDEX.md](INDEX.md)** · facets: [actor](byActor/) · [technique](byTechnique/) · [platform](byPlatform/)

<table>
<tr>
<td align="center" valign="top" width="33%"><a href="days/2027/01/2027-01-01_Debian-anacron-Backdoor-CVE-2026-159651-Hidden-Hash-Trigger-Root-tmp-File-Google/"><img src="days/2027/01/2027-01-01_Debian-anacron-Backdoor-CVE-2026-159651-Hidden-Hash-Trigger-Root-tmp-File-Google/kill_chain.svg" alt="2027-01-01 kill chain" width="240"></a><br><sub><b>2027-01-01</b><br>Unattributed</sub></td>
<td align="center" valign="top" width="33%"><a href="days/2026/12/2026-12-31_Argo-CD-Repo-Server-RCE-CVE-2026-159562-CVE-2026-159564-Symlink-Git-Kustomize-Helm-Post-Renderer/"><img src="days/2026/12/2026-12-31_Argo-CD-Repo-Server-RCE-CVE-2026-159562-CVE-2026-159564-Symlink-Git-Kustomize-Helm-Post-Renderer/kill_chain.svg" alt="2026-12-31 kill chain" width="240"></a><br><sub><b>2026-12-31</b><br>Unattributed</sub></td>
<td align="center" valign="top" width="33%"><a href="days/2026/12/2026-12-30_AWS-CloudWatch-DKIM-Replay-PayPal-Callback-Phishing-KnowBe4/"><img src="days/2026/12/2026-12-30_AWS-CloudWatch-DKIM-Replay-PayPal-Callback-Phishing-KnowBe4/kill_chain.svg" alt="2026-12-30 kill chain" width="240"></a><br><sub><b>2026-12-30</b><br>Unattributed</sub></td>
</tr>
<tr>
<td align="center" valign="top" width="33%"><a href="days/2026/12/2026-12-29_Orlando-Health-ARTEX-Hospital-Outage-Epic-Downtime-FBI-FLASH-Indicators/"><img src="days/2026/12/2026-12-29_Orlando-Health-ARTEX-Hospital-Outage-Epic-Downtime-FBI-FLASH-Indicators/kill_chain.svg" alt="2026-12-29 kill chain" width="240"></a><br><sub><b>2026-12-29</b><br>Unattributed (ARTEX operators)</sub></td>
<td align="center" valign="top" width="33%"><a href="days/2026/12/2026-12-28_StormBamboo-Nepal-Tibet-Flood-Lure-HEADACHE-Sliver-Bagmati-Mailbox-Volexity/"><img src="days/2026/12/2026-12-28_StormBamboo-Nepal-Tibet-Flood-Lure-HEADACHE-Sliver-Bagmati-Mailbox-Volexity/kill_chain.svg" alt="2026-12-28 kill chain" width="240"></a><br><sub><b>2026-12-28</b><br>StormBamboo</sub></td>
<td align="center" valign="top" width="33%"><a href="days/2026/12/2026-12-27_NemesIIS-CVE-2026-142748-IIS-ASP-NET-Runtime-Compilation-RCE-Machine-Key-Theft-Ransomware-Huntress/"><img src="days/2026/12/2026-12-27_NemesIIS-CVE-2026-142748-IIS-ASP-NET-Runtime-Compilation-RCE-Machine-Key-Theft-Ransomware-Huntress/kill_chain.svg" alt="2026-12-27 kill chain" width="240"></a><br><sub><b>2026-12-27</b><br>Multiple unattributed operators</sub></td>
</tr>
</table>
<!-- AUTOGEN:GALLERY:END -->

---

## What this is

This repository is my personal **detection journal**. Every day I pick one high-impact, technically meaty case from the threat-intel feed (vendor write-ups from Mandiant, Microsoft, Volexity, Unit 42, ESET, Talos, Securelist, SentinelOne, CrowdStrike, Dragos, plus DFIR Report and CISA advisories) and translate it into **deployable detection content**:

- **Sigma** rules — vendor-agnostic, convertible via `pySigma` / `uncoder` / `sigmac`.
- **KQL** queries — Microsoft Sentinel and Defender XDR.
- **YARA** rules — file and process memory.
- **Suricata / Snort** signatures — when network surface is relevant.
- **PEAK / TaHiTI hunting hypotheses** — with baselines and discriminating signals.

Across all cases the tooling also rolls up three repo-wide artifacts: an **aggregated IOC feed** (`feeds/` — deduped CSV, STIX 2.1 bundle, plaintext blocklists), **MITRE ATT&CK Navigator coverage layers** (`navigator/`), and a **CISA KEV cross-reference** (`kev.md` per case + `feeds/kev_overlay.csv`) flagging which CVEs are exploited in the wild.

Each entry is grounded on a published, sourced case, so it stays defensible and reproducible.

---

## What this is **not**

- Not a feed for production blocklists. Validate every IOC before wiring it into preventive controls — confidence levels are documented, but circumstances change.
- Not a SigmaHQ replacement. Upstream-quality rules go to [SigmaHQ](https://github.com/SigmaHQ/sigma) via PR; this is the **lab notebook** that precedes that step.
- Not weaponised PoCs. All offensive snippets here are publicly documented and live for **detection design**, not exploitation.

---

## Repository layout

```
detection-diary/
├── README.md               ← landing page; gallery block is AUTO-GENERATED
├── INDEX.md                ← AUTO-GENERATED — gallery + chronological-by-month + facet links
├── CHANGELOG.md
├── LICENSE
├── .gitignore
│
├── days/                   ← source of truth — sharded by year/month
│   └── YYYY/
│       └── MM/
│           └── YYYY-MM-DD_<slug>/
│               ├── README.md       ← YAML frontmatter + the 15-section write-up
│               ├── kill_chain.svg  ← adaptive light/dark kill-chain diagram (mandatory since Day 13)
│               ├── sigma/*.yml
│               ├── kql/*.kql
│               ├── yara/*.yar
│               ├── suricata/*.rules
│               ├── hunts/*.md
│               ├── iocs.csv
│               └── kev.md          ← CISA KEV cross-reference (only when the case has CVEs)
│
├── docs/                   ← AUTO-GENERATED GitHub Pages gallery (Settings -> Pages -> /docs)
│   ├── index.html          ← self-contained filterable gallery, light/dark
│   ├── data.json           ← one record per case (frontmatter + KEV overlay)
│   └── thumbs/*.svg         ← kill-chain thumbnails
│
├── feeds/                  ← AUTO-GENERATED aggregated threat-intel feed
│   ├── iocs_all.csv         ← every IOC deduped, with first_seen / last_seen
│   ├── kev_overlay.csv      ← CVE <-> CISA KEV cross-reference (exploited-in-the-wild + due dates)
│   ├── stix/*.json          ← STIX 2.1 bundle (OpenCTI / MISP / any TIP)
│   └── blocklists/*.txt      ← one indicator per line (firewall / proxy / DNS / EDR)
│
├── navigator/              ← AUTO-GENERATED MITRE ATT&CK Navigator layers
│   ├── coverage-enterprise.json  ← cumulative coverage heatmap (Enterprise)
│   ├── coverage-ics.json    ← cumulative coverage heatmap (ICS)
│   └── cases/*.json          ← one layer per case
│
├── byActor/                ← AUTO-GENERATED view: one folder per cluster / alias
├── byTechnique/            ← AUTO-GENERATED view: one folder per MITRE ATT&CK ID
├── byPlatform/             ← AUTO-GENERATED view: one folder per platform tag
│
└── tools/
    ├── validate_all.py     ← offline multi-format validator (recursive days/**)
    ├── sigma_check.py      ← Sigma-only offline validator
    ├── lint_sigma.sh       ← Sigma wrapper
    ├── lint_all.sh         ← full chain wrapper
    ├── generate_index.py   ← rebuilds INDEX.md (+ README gallery block) + byActor/ + byTechnique/ + byPlatform/
    ├── generate_site.py    ← rebuilds the docs/ Pages gallery (category accent + KEV badges)
    ├── generate_kev_overlay.py  ← CVE <-> CISA KEV cross-reference (current month by default)
    ├── generate_ioc_feed.py     ← aggregates all iocs.csv -> feeds/ (CSV + STIX + blocklists)
    ├── generate_navigator.py    ← builds navigator/ ATT&CK coverage layers
    ├── kev_cache/           ← local cache of the CISA KEV catalog (offline fallback)
    └── RUNBOOK.md           ← canonical daily run order (scoped vs cumulative)
```

> The day folders are **sharded by year/month** so the tree stays browsable and the
> tooling stays fast as the journal grows — but the layout is cosmetic: every link is
> computed from the file location and the chronology comes from each case's `date:`
> field, not its path. `INDEX.md`, the README gallery block, `byActor/`, `byTechnique/`,
> `byPlatform/` and everything under `docs/` are **auto-generated** from the YAML
> frontmatter at the top of each day's `README.md`. To rebuild after adding or editing a day:
>
> ```bash
> python3 tools/generate_kev_overlay.py   # CISA KEV cross-ref — current month only (--all to backfill)
> python3 tools/generate_index.py         # INDEX.md + README gallery + by* facet views
> python3 tools/generate_site.py          # docs/ Pages gallery (index.html + data.json + thumbs)
> python3 tools/generate_ioc_feed.py      # feeds/ aggregated IOC feed (CSV + STIX + blocklists)
> python3 tools/generate_navigator.py     # navigator/ ATT&CK coverage layers
> ```
> See `tools/RUNBOOK.md` for which tools are month-scoped vs cumulative.
>
> Do not edit the generated files by hand — your changes will be wiped on the next regen.

---

## Naming convention

```
days/YYYY/MM/YYYY-MM-DD_<short-slug>/
```

- `YYYY-MM-DD` is the date the **class was delivered**, not the date the case was disclosed.
- `<short-slug>` is the campaign ID, malware family or actor (kebab-case). Examples:
  - `2026-05-11_UAT-8302-China-Government-Espionage`
  - `2026-05-04_C0063-Poland-Wiper`
  - `2026-05-03_BAUXITE-CyberAvengers-AA26-097A`

---

## The 15-section per-day README standard

Every `days/<slug>/README.md` follows the same 15 canonical sections, in this exact order, with exact heading names. A reader landing on GitHub without any chat context must be able to understand the attack, the TTPs, the detections and the incident response from that one file alone.

1. Frontmatter YAML (`date`, `title`, `clusters`, `cluster_country`, `techniques_enterprise`, `techniques_ics`, `platforms`, `sectors`).
2. `# <Title>` — main heading from the frontmatter.
3. `## TL;DR` — 3–5 sentences: what happened, who, when, victim sector, dwell time, why it matters.
4. `## Attribution and confidence` — cluster + aliases + explicit `high` / `medium` / `low` confidence.
5. `## Kill chain — summary table` — `Stage | MITRE | Detail` rows.
6. An embedded `kill_chain.svg` reference — mandatory adaptive light/dark diagram. Each day uses the relative path inside its own folder; an example that exists today is [`days/2026/05/2026-05-09_Albiriox-Android-MaaS-AcVNC/kill_chain.svg`](./days/2026/05/2026-05-09_Albiriox-Android-MaaS-AcVNC/kill_chain.svg).
7. `## Stage-by-stage detail` — sub-heading per stage with real commands, hashes, paths.
8. `## RE notes` *(optional — only if a public sample exists)*.
9. `## Detection strategy` — telemetry that matters + detection coverage table + threat hunting hypotheses.
10. `## Incident response playbook` — five sub-sections (NIST 800-61): triage, artifacts, IR commands, containment, recovery validation.
11. `## IOCs` — top indicators in a table; full set in `iocs.csv`.
12. `## Secondary findings` — 2–3 short bullets with the week's other relevant incidents.
13. `## Pedagogical anchors` — 3–5 bullets with the durable lesson.
14. `## What's in this folder` — table linking every file in the day folder.
15. `## Sources` — 5–10 Markdown links in standard `[Title]` plus URL format, mostly vendor blog posts and CISA advisories.

---

## Rule metadata standard

Every Sigma rule must include:

```yaml
title:        # imperative, < 80 chars
id:           # UUID v4
status:       # experimental | test | stable | deprecated
description:  # 2–4 lines, plain English, what + why
references:
  - https://...
author:       # Jarmi
date:         # YYYY/MM/DD
tags:
  - attack.<tactic>          # use hyphens, not underscores
  - attack.<technique-id>
logsource:    # generic categories (process_creation, image_load, file_event, network_connection, registry_set)
detection:
  ...
falsepositives:
  - ...                      # always at least one — be honest
level:        # informational | low | medium | high | critical
```

Every KQL file starts with a header comment block:

```kql
// Title:        Lateral Movement via Rubeus S4U2self with TGS Burst
// Id:           uuid-v4
// MITRE:        T1558.003, T1550.003
// Reference:    https://...
// Author:       Jarmi
// Date:         2026-05-04
// Tested on:    Sentinel (DeviceProcessEvents, SecurityEvent)
// FP notes:     Legitimate constrained delegation cases; baseline before deploy.
```

Every YARA rule keeps the `meta:` block populated with `author = "Jarmi"`, `description`, `date`, `reference`, `confidence` and `family`. Every declared `$string` must be referenced in `condition:`.

Suricata 7.x is the target version: `dsize:X<>Y` for ranges, HTTP modifiers as sticky buffers (`http.method; content:"POST";`), unique `sid`, `msg:"..."` always in English.

---

## How to use

### Microsoft Sentinel / Defender XDR

```kql
// Drop the .kql contents into:
// Sentinel → Analytics → Create → Scheduled query rule
// or Defender XDR → Hunting → Custom detection rule
```

### Sigma → vendor target

```bash
pip install pysigma pysigma-backend-microsoft365defender
sigma convert -t microsoft365defender days/2026/05/2026-05-04_C0063-Poland-Wiper/sigma/*.yml
```

If you operate Splunk, run `sigma convert -t splunk -p sysmon <rule>.yml` against the Sigma files on your side. The repo no longer ships `.spl` artifacts — see the CHANGELOG entry from 2026-05-11 for rationale.

### YARA — scan a triage image

```bash
yara -r days/2026/05/2026-05-04_C0063-Poland-Wiper/yara/*.yar /mnt/triage/
```

### Suricata — load a ruleset

```bash
suricata -T -S days/2026/05/2026-05-11_UAT-8302-China-Government-Espionage/suricata/uat8302_c2_domains_subnet.rules
```

---

## Validation

Validation runs **locally before each commit** — no CI involved. Three entry points:

```bash
# 1) Quick offline check — no external tools, just PyYAML
python3 tools/validate_all.py

# 2) Full chain — runs offline check + every external tool you have installed
./tools/lint_all.sh

# 3) Sigma-only quick path (fast)
./tools/lint_sigma.sh
```

What gets validated:

| Format | Offline (`validate_all.py`) | External tool (`lint_all.sh`) |
|---|---|---|
| Sigma `.yml` | UUID, status, level, modifiers, condition refs | `sigma check` |
| YARA `.yar` | rule blocks, brace balance, `condition:` section, dup names | `yara -w rule.yar /dev/null` |
| Suricata `.rules` | action, sid uniqueness, body, msg/rev | `suricata -T -S rule.rules` |
| KQL `.kql` | bracket balance, header comments, keyword presence, trailing-pipe | — |
| CSV `iocs.csv` | header schema, row width | — |
| YAML | strict load | — |
| Markdown | broken relative links | `markdownlint` |
| Bash `.sh` | `bash -n` if available | `shellcheck` |

Recommended install for the full local chain:

```bash
pip install --user pysigma sigma-cli \
            pysigma-backend-microsoft365defender pysigma-pipeline-sysmon yamllint
sudo apt-get install -y yara suricata shellcheck
npm install -g markdownlint-cli
```

---

## Test before you ship

Every rule should be exercised — at minimum mentally — against [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) tests for the same technique IDs.

When in doubt, follow the [PEAK Threat Hunting Framework](https://www.splunk.com/en_us/blog/security/peak-threat-hunting-framework.html):

1. **Prepare** — what hypothesis am I testing?
2. **Execute** — run the hunt, baseline, refine.
3. **Act on Knowledge** — promote to detection, document false-positive surface, harden.

---

## Index

See [`INDEX.md`](INDEX.md) for the chronological + thematic index of all cases.

---

## Source policy

- **Triangulate.** Every case must reference at least two independent sources (vendor write-up + agency advisory, or two vendors with overlap).
- **Cite primary.** Always link to the original write-up, not aggregator headlines.
- **Mark confidence.** When attribution is contested, document both views and the evidence each anchors on.
- **Never invent IOCs, hashes or CVEs.** If a hash isn't published, the rule is heuristic and labelled as such.

---

## Contributing

This is primarily a personal notebook, but PRs that fix typos, broken links, FP-surface notes or that tighten a rule's false-positive surface are welcome. Upstream-quality detections belong in [SigmaHQ](https://github.com/SigmaHQ/sigma) via PR; this repo is the lab notebook that precedes that step.
