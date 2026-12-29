---
date: 2026-12-29
title: "Orlando Health names ARTEX: a hospital group on paper for a week, and what the public indicators can and cannot tell you"
clusters: ["Unattributed (ARTEX operators)"]
cluster_country: "Unattributed"
techniques_enterprise: [T1136.003, T1098.001, T1110.003, T1595, T1190, T1078, T1078.004, T1098.003, T1134.001, T1558.003, T1550.002, T1550.003, T1114.002, T1530, T1074.001, T1090.003, T1071.001, T1087.004, T1505.003]
techniques_ics: []
platforms: [windows, cloud-multi]
sectors: [healthcare]
category: other
---

# Orlando Health names ARTEX: a hospital group on paper for a week, and what the public indicators can and cannot tell you

## TL;DR

On the evening of 2026-12-20 Orlando Health, a health system with hospitals in Florida and Alabama, took select IT systems offline; staff worked on paper, and by 2026-12-27 it was reloading its patient census into the Epic record system. On 2026-12-24 it named the attacker tool: "Artex, an AI-enabled hacking tool" (BleepingComputer, 2026-12-26). ARTEX is an open-source framework in which AI agents run the stages of an intrusion; the FBI has warned about it twice (FLASH-20261113-001 and a PSA on 2026-12-05) and Unit 42 published user-agent strings on 2026-12-15. Orlando Health has not said how the attackers got in, whether data was taken, or who they are, so this case is about two things that are public: what a hospital does when the record system is down, and which ARTEX traces defenders can look for in their own logs. Today's angle: a tool name is not an entry point, and public ARTEX indicators are hunting leads, not proof.

## Attribution and confidence

- **Cluster:** none. ARTEX is a tool used by many operators (FBI: "a variety of malicious cyber actors"). Unit 42 ties ARTEX use in one extortion incident to the Com-affiliated brand Inception (CL-CRI-1331); that is a different incident and is not linked to Orlando Health by any source.
- **Vendor / dates:** Orlando Health notices (via BleepingComputer 2026-12-26 and Security Affairs 2026-12-27); FBI FLASH-20261113-001 (2026-11-13); FBI PSA I-120526 (2026-12-05); Unit 42 note 2026-12-15.
- **Confidence:** high that Orlando Health publicly attributed the disruption to a cyberattack by ARTEX and that the outage began 2026-12-20; low for everything else: entry vector, data theft and operator are not disclosed.

| Overlap | Observation | Weight |
|---|---|---|
| Vortex leak-site claim | Lawsuits cited by Nurse.org and Fox 35 say a group called Vortex listed Orlando Health around 2026-11-19 with 10.91 GB and 21,000+ files. Orlando Health has not verified it. The date is a month before the outage. | Do not merge with the December outage |
| Inception (CL-CRI-1331) | Unit 42 saw ARTEX in an Inception extortion incident (2026-12-15); targets so far include healthcare. | Context only, no link to this victim |
| Storm-3358 / Storm-0940 | FBI lists their infrastructure in the FLASH (ARTEX servers, WISP C2, ConnectWise campaign). | Source of the IP list, not an attribution |
| Repo genealogy | 2026-11-18 ARTEX AI pentest agents (Amazon MadPot); 2026-11-11 Microsoft agentic AI GitHub secrets to Key Vault; 2026-12-27 NemesIIS (ARTEX share unknown). | Same tool class, different victims |

## Kill chain — summary table

The first two rows are what Orlando Health says; the last rows are the ARTEX pattern the FBI documents for other victims. Entry and attacker steps at Orlando Health are **not public**.

| Stage | MITRE | Detail |
|---|---|---|
| Entry | not disclosed | Orlando Health has not said how attackers got in. |
| ARTEX-class intrusion (FBI, other victims) | T1595, T1190, T1078, T1078.004 | Automated recon, known flaws, valid accounts; some intrusions reached privileged access in under three hours. |
| Identity abuse (FBI) | T1098.003, T1134.001, T1558.003, T1550.002, T1550.003 | Role and token abuse, Kerberoasting, pass-the-hash and pass-the-ticket. |
| Collection (FBI) | T1114.002, T1530, T1074.001 | Mailbox and cloud storage access, local staging. |
| Defender decision | not applicable | Evening of 2026-12-20: select systems taken offline on purpose. |
| Downtime | not applicable | Paper charts, paper imaging orders, watermarked paper prescriptions, 400 Epic Chromebooks. |
| Recovery | not applicable | Contained on 2026-12-26; consultant attestation before restoration; Epic census reload from 2026-12-27. |

![Orlando Health and ARTEX kill chain](./kill_chain.svg)

The left lane is the hospital timeline from the outage decision to the Epic reload; the right lane is what is known about ARTEX and its public indicators. Detection anchors are the ARTEX user-agent strings, the FBI infrastructure list and large bursts of account or credential changes, all marked as hunting leads.

## Stage-by-stage detail

### 1. 2026-12-20, evening: systems taken offline
Orlando Health says it "purposefully took select technology systems offline" to protect patients and the systems (BleepingComputer). Reports describe email, outside phone lines, scheduling and the MyChart portal as affected; the hospitals' emergency rooms stayed open.

### 2. 2026-12-21 to 2026-12-22: first notices
The first public notice (2026-12-21) called it a "cyber event". Imaging centers asked patients to bring paper copies of their orders or let staff obtain a verbal order from the referring doctor.

### 3. Downtime operations
Government agencies approved temporary use of watermarked paper prescription forms. Epic, the record vendor, supplied 400 Chromebooks. Payroll ran on schedule, with a password reset for the timekeeping system (Security Affairs).

### 4. 2026-12-23 to 2026-12-24: containment and the name
On 2026-12-23 Orlando Health said recovery could take "a few days to a few weeks". On 2026-12-24 it called the incident a cyberattack and named Artex (The Next Web; Trend & Ticker).

### 5. 2026-12-25 to 2026-12-26: resets and attestation
Employees were required to reset passwords. On 2026-12-26 Orlando Health said it believes the incident is contained, and that it is waiting for consultants to attest that systems are clean before restoration planning with vendors such as Epic.

### 6. 2026-12-27: Epic reload begins
The update of 2026-12-27 says its teams started reloading the hospital census into Epic, followed by testing at one facility. No date is given for all sites.

### 7. What ARTEX is
An open-source agentic penetration-testing framework published in July 2026; the developer withdrew the repository on 2026-10-08, but forks and a paid version exist. The FBI counted 1,600+ publicly reachable consoles in early November and says intrusions have reached privileged access in under three hours. It cites no CVEs: operators use known weaknesses such as unsigned SAML assertions, hardcoded passwords and unrotated keys. Unit 42 recorded the user agents `Mozilla/5.0 (artex-recon)`, `Mozilla/5.0 (spa-api-recon)`, `Mozilla/5.0 (spa-api-recon spider)` and `python-requests/2.34.2`, an ARTEX console briefly exposed on port 8787, and temporary mailboxes with an `artex<n>@` prefix.

What the FBI FLASH describes at **other victims**, phase by phase. None of it is confirmed for Orlando Health. The traces marked with * are standard Windows or Entra telemetry added by the author, not text of the FLASH.

| Phase | What it does | Trace |
|---|---|---|
| Recon | Web directory fuzzing (500+ requests), vulnerability scans, permission tests with Azure credentials (test blob writes and deletes, ARM dry runs) | Bursts of errors from one source; sub-second blob write and delete; ARM dry runs across resource types |
| Initial access | Unsigned SAML assertions, SQL injection, SSRF, XXE, anonymous file upload, missing API authentication, admin passwords in JavaScript bundles, partner and vendor trust | Application login with no matching login at the identity provider*; sequential requests to login and search endpoints |
| Persistence | JSP and PHP web shells (also through MySQL log poisoning), Kudu API abuse, new credentials on existing OAuth applications | New `.aspx`, `.jsp` or `.php` files; Entra "Add service principal credentials"* |
| Privilege escalation | Kerberoasting, LAPS password reads, DCSync of the krbtgt key; more than 110,000 AD objects listed in one network | EID 4769 with encryption 0x17*; EID 4662 with replication rights from a host that is not a domain controller* |
| Lateral movement | Pass-the-ticket, WinRM, Kerberos relay, SMB relay; a map of the hosts without CrowdStrike Falcon. Pass-the-hash was blocked by endpoint protection | EID 4624 type 3 from unusual hosts*; WinRM on ports 5985 and 5986* |
| Collection and exit | Bulk mailbox, database and blob reads, 100 GB staging volumes, command output sent to rotating webhook.site endpoints, Tor, residential proxies, Chisel and SoftEther tunnels | DNS for `webhook.site` from servers*; one identity that reads a whole storage account |

ARTEX is written in Go and has no model of its own: it calls external providers (Claude, GPT, DeepSeek, GLM, Grok, Kimi). Source: FBI FLASH-20261113-001.

### 8. What is not known
How the attackers entered; whether any data was taken; who ran ARTEX; which Orlando Health systems were encrypted, if any. Do not fill these gaps with the lawsuits' Vortex claim, which is dated a month earlier and unverified.

## Detection strategy

### Telemetry that matters
- Web and proxy logs with the full User-Agent header (IIS, nginx, reverse proxy, WAF).
- DNS and egress logs from servers and jump hosts (Sysmon EID 22 and 3, Defender `DeviceNetworkEvents`).
- Identity audit: Entra `AuditLogs` and `SigninLogs`, Windows Security EID 4720, 4728, 4769, 4624.
- Cloud and SaaS audit for service principal credential additions.
- EHR and clinical downtime logs, kept offline: they matter for recovery, not for detection.

### Detection coverage

| Engine | File | Logic |
|---|---|---|
| Sigma | `sigma/01_artex_user_agent_in_web_or_proxy_logs.yml` | ARTEX user-agent strings in proxy or web server logs. |
| Sigma | `sigma/02_artex_fbi_published_domain_lookup.yml` | DNS lookup of the FBI-listed LLM reseller domain. |
| Sigma | `sigma/03_artex_fbi_published_ip_connections.yml` | Outbound connections to FBI-listed ARTEX or WISP infrastructure. |
| Sigma | `sigma/04_scripting_process_lookup_of_llm_api_hosts.yml` | Scripting interpreters resolving LLM API hosts (hunting aid, many benign matches). |
| KQL | `kql/k1_artex_network_indicators_and_user_agents.kql` | Defender network contacts plus IIS user agents. |
| KQL | `kql/k2_llm_api_egress_from_servers_and_scripts.kql` | LLM API egress from servers and scripting processes. |
| KQL | `kql/k3_identity_bursts_accounts_credentials_and_spray.kql` | Bursts of account creation, credential additions and sign-in failures. |
| YARA | `yara/artex_user_agent_strings.yar` | ARTEX user-agent strings in log files, pcap extracts or memory images (low confidence). |
| Suricata | `suricata/artex_orlando_health.rules` | User agents, SNI and DNS of the reseller domain, FBI IP list, console port. |

### Threat hunting hypotheses
- **H1:** automated recon from one source shows up as high-rate requests with an ARTEX or `spa-api-recon` user agent. See [peak_h1](./hunts/peak_h1_artex_recon_user_agents_and_request_bursts.md).
- **H2:** the identity phase leaves bursts of new accounts, role changes or service principal credentials within seconds. See [peak_h2](./hunts/peak_h2_identity_bursts_new_accounts_and_credentials.md).
- **H3:** a server or jump host that has no business calling an LLM API is a possible operator foothold. See [peak_h3](./hunts/peak_h3_llm_api_egress_from_servers.md).

## Incident response playbook

### First 60 minutes (triage)
1. Preserve logs before containment: web, proxy, identity, EDR. The FBI asks for this explicitly.
2. Decide the downtime level with the clinical lead and write the decision down; paper forms and phone trees are already part of the plan.
3. Isolate by identity first: revoke sessions and tokens of suspect accounts, disable stale service accounts and app credentials.
4. List internet-facing and vendor-facing applications, including peripheral ones; look at admin interfaces such as Kudu or SCM.
5. Keep third-party connections that were part of the incident disabled until the vendor gives restoration instructions.
6. Search the last 30 days for the ARTEX user agents and the FBI infrastructure (queries below).
7. Start a clean-environment attestation plan with the response firm before any restoration.

### Artifacts to collect

| Artifact | Path | Tool | Why |
|---|---|---|---|
| Web and proxy logs | IIS `%SystemDrive%\inetpub\logs\LogFiles`, nginx `/var/log/nginx/` | copy, `grep` | Recon bursts and user agents |
| Windows Security log | `C:\Windows\System32\winevt\Logs\Security.evtx` | `EvtxECmd` | 4720, 4728, 4769, 4624 patterns |
| Entra audit and sign-in logs | tenant export | Graph, Sentinel | Credential additions, role changes, spray |
| EDR network telemetry | `DeviceNetworkEvents` | Defender XDR | LLM API egress, FBI IPs |
| Web shell candidates | new `.aspx`, `.jsp`, `.php` in application paths | `find`, YARA | FBI lists them as a persistence pattern |

### IR queries and commands

```powershell
# IIS logs: ARTEX user agents (last files only; adjust path)
Get-ChildItem C:\inetpub\logs\LogFiles -Recurse -Filter *.log |
  Select-String -Pattern 'artex-recon|spa-api-recon|artex-auth-pentest|python-requests/2\.34\.2' |
  Select-Object -First 200 Path, LineNumber, Line
```

```bash
# nginx / Apache access logs
grep -hiE 'artex-recon|spa-api-recon|artex-auth-pentest' /var/log/nginx/access.log* /var/log/apache2/access.log* | head -200
```

```kql
// Accounts created within seconds of each other (Entra)
AuditLogs
| where OperationName == "Add user"
| summarize Created = count(), First = min(TimeGenerated), Last = max(TimeGenerated) by bin(TimeGenerated, 1m), tostring(InitiatedBy)
| where Created >= 5
```

### Containment, eradication, recovery
- **Exit criteria:** entry vector found and closed; all accounts and keys that were reachable rotated, including service principals and API keys; consultant attestation of a clean environment; monitoring in place before reconnecting each application.
- **What NOT to do:** do not block only the published IPs and call it done (they are historical and transient); do not restore from a backup without checking when the intruder first got in; do not reconnect Epic or other vendor links before the attestation; do not treat a leak-site claim as proof of what was taken.

### Recovery validation
Reload and test one facility first (as Orlando Health did), reconcile paper records against the system, confirm no new accounts or credentials appeared after the clean point, and keep heightened logging for at least 30 days.

## IOCs

Summary of the main entries; the full list is in `iocs.csv`. All are **historical and transient** per the FBI, taken from FLASH-20261113-001, the PSA of 2026-12-05 and Unit 42. **None is published as an Orlando Health indicator.** No hashes were published for this case. KEV status: not applicable (no CVE; the FBI cites none).

| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| string | Mozilla/5.0 (artex-recon) | ARTEX user agent | medium | Unit 42 2026-12-15 |
| string | Mozilla/5.0 (spa-api-recon) | ARTEX api-recon user agent | medium | Unit 42 2026-12-15 |
| string | artex-auth-pentest | Example user agent | medium | FBI PSA 2026-12-05 |
| string | python-requests/2.34.2 | Generic library user agent seen with ARTEX; noisy | low | Unit 42 2026-12-15 |
| ipv4 | 38.244.50.120 | ARTEX host, South Korea campaign | medium | FBI FLASH 2026-11-13 |
| ipv4 | 199.19.95.66 | WISP C2 (Storm-3358) | medium | FBI FLASH 2026-11-13 |
| ipv4 | 91.92.240.238 | ARTEX server (Storm-3358) | medium | FBI FLASH 2026-11-13 |
| ipv4 | 144.172.64.60 | ConnectWise campaign | medium | FBI FLASH 2026-11-13 |
| domain | xcai.pro | LLM API reseller | medium | FBI FLASH 2026-11-13 |
| note | TCP 8787 | Default ARTEX console port | low | Unit 42; FBI-cited research |
| note | api.deepseek.com, open.bigmodel.cn, api.x.ai, api.anthropic.com | LLM API hosts the FBI says to investigate; legitimate services | low | FBI FLASH 2026-11-13 |

## Secondary findings

- **University Hospitals (Cleveland) and Rhysida, 2026-12-28:** Rhysida says it holds 325 GB, including the research archive, from access on 2026-10-21 and 2026-10-22; the hospital's own notices say research participant files were exposed. The group says it is selling the data (Ideastream).
- **Singapore NHG Health:** a breach affecting about 1.1 million people; the health minister suggested attackers may have used AI tools, but ARTEX has not been confirmed there (BleepingComputer).
- **Vortex claim against Orlando Health:** lawsuits say the group listed the system around 2026-11-19; unverified and possibly a separate event.

## Pedagogical anchors

- A named tool is not an entry point: ARTEX tells you how fast the attacker works, not how they got in.
- Public indicator lists are historical; the FBI itself says to check them against current telemetry before blocking.
- Downtime procedures are a security control: paper orders, paper prescriptions and a vendor loan of devices let a hospital keep care going.
- Restore in order: attestation first, then one site, then the rest.
- Do not merge two stories because they share a victim name: the Vortex claim is a month earlier than the outage.

## What's in this folder

| File | Purpose | Link |
|---|---|---|
| README.md | This write-up. | [README.md](./README.md) |
| kill_chain.svg | Hospital timeline and ARTEX context diagram. | [kill_chain.svg](./kill_chain.svg) |
| iocs.csv | Indicators with context and confidence. | [iocs.csv](./iocs.csv) |
| sigma/ | Four Sigma rules. | [sigma/](./sigma/) |
| kql/ | Three KQL queries. | [kql/](./kql/) |
| yara/ | One YARA file (log and memory strings). | [yara/](./yara/) |
| suricata/ | Suricata rules. | [suricata/](./suricata/) |
| hunts/ | Three PEAK hunts. | [hunts/](./hunts/) |

## Sources

- [BleepingComputer: Orlando Health confirms disruption caused by AI-powered ARTEX cyberattack (2026-12-26)](https://bleepingcomputer.com/news/security/orlando-health-confirms-ai-powered-artex-cyberattack)
- [Security Affairs: Orlando Health confirms Artex AI cyberattack behind hospital IT outage (2026-12-27)](https://securityaffairs.com/206556/ai/orlando-health-confirms-artex-ai-cyberattack-behind-hospital-it-outage.html)
- [The Next Web: Orlando Health believes it has contained an AI attack](https://thenextweb.com/news/orlando-health-cyberattack-artex-ai-hospitals)
- [Trend & Ticker: Orlando Health starts reloading Epic records (2026-12-28)](https://trendandticker.com/news/technology/2026-12-28/orlando-health-artex-cyberattack-epic-reload)
- [FBI FLASH-20261113-001: ARTEX Autonomous Penetration Testing Framework](https://www.ic3.gov/csa/2026/261113.pdf)
- [FBI PSA I-120526: AI-enabled attacks and updated indicators](https://www.ic3.gov/PSA/2026/PSA261205)
- [Unit 42 timely threat intel: ARTEX use tied to CL-CRI-1331 (2026-12-15)](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-15-ARTEX-use-in-CL-CRI-1331-activity.txt)
- [Nurse.org: Orlando Health outage lawsuits and the Vortex claim](https://nurse.org/news/orlando-health-nurse-cyberattack-lawsuit/)
- [Ideastream: Rhysida claims University Hospitals data (2026-12-28)](https://www.ideastream.org/health/2026-12-28/ransomware-group-claims-its-selling-university-hospitals-data-from-cybersecurity-incident)
