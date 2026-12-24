# PEAK hunt H2 - Egress to the collector and credential rotation scope

> Limits: the published build has two bugs that stop exfiltration (a mixed directory list raises `ValueError`, and helper names are deleted while the thread still needs them). This hunt therefore looks for proof of contact, but does not use lack of contact as proof of safety. Collector IP, port and path are published by StepSecurity.

## Prepare

**Hypothesis.** If a host or CI job imported pymilvus 3.0.6 or 3.1.0rc122, or a repaired variant of the same payload, it tried to POST gzipped JSON to `131.162.125.176:8080/collect`, and the credentials readable by that process are in rotation scope.

**ATT&CK.** T1552.001, T1005, T1048.003, T1071.001.

**Data sources.** `DeviceNetworkEvents`, `CommonSecurityLog`, `Syslog`, cloud flow logs, proxy logs, Zeek `conn.log` and `http.log`, CI job logs, cloud and Git provider audit logs. Content: `sigma/01`, `sigma/03`, `kql/k1`, `kql/k3`, `suricata/pymilvus_306_stealer_network_2026.rules`.

**Scope window.** 2026-12-22 07:00 UTC to today.

## Execute

**Method.**

1. Run `kql/k1` and `kql/k3`. Include blocked and failed attempts, because an attempt proves the payload ran.
2. Search exported network logs:

```bash
# Author: Jarmi
grep -RnF '131.162.125.176' <add_firewall_or_proxy_log_dir>
zcat -f <add_zeek_log_dir>/conn.*.log* | grep -F '131.162.125.176'
zcat -f <add_zeek_log_dir>/http.*.log* | grep -F '131.162.125.176' | grep -F '/collect'
```

3. Map each hit, and each confirmed import from H1, to a host, container or CI job. Shared NAT addresses need the time and source port.
4. For each of them, list what the process could read:

| Credential group | Collected location | Rotate |
|---|---|---|
| Process environment | environment variables, `/proc/1/environ` | Every secret injected in the job or container |
| Cloud and cluster | `~/.aws`, `~/.aws-vault`, `~/.azure`, `~/.kube`, `~/.vault-token` | Access keys, refresh tokens, kubeconfig credentials, Vault tokens |
| Source control | `~/.git-credentials`, `~/.gitconfig`, GitLab tokens, Git Credential Manager | Personal and deploy tokens |
| AI tools | `~/.claude`, `~/.codex`, `~/.openai`; Gemini, OpenCode and OpenClaw (exact paths not published) | API keys and sign-in sessions |
| Shell | Bash and Zsh startup files and history | Any secret typed or exported there |

5. Review use of those credentials since 2026-12-22 07:00 UTC: new source IPs, new keys or tokens, new repositories, workflows or releases.
6. Look for the technique beyond this package:

```kql
// Author: Jarmi
// Low confidence: Python on hosts talking plain HTTP to a rare public IP
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where InitiatingProcessFileName startswith "python" and RemoteIPType == "Public"
| where RemotePort in (80, 8000, 8080, 8888)
| summarize FirstSeen = min(Timestamp), Connections = count(), Devices = dcount(DeviceId), Urls = make_set(RemoteUrl, 5), Commands = make_set(InitiatingProcessCommandLine, 5) by RemoteIP, RemotePort
| where Devices <= 2
| order by FirstSeen desc
```

## Act

**Expected benign.** Analysts and sandboxes contacting the IP; log lines from threat-intel lookups; for step 6, development servers, package mirrors on port 8080 and model endpoints.

**Escalation.**
- Any successful connection to the collector: treat the credentials as stolen, isolate the host, rotate first and investigate second. Keep the package file, since it may be a variant that works.
- Import confirmed without contact: rotate anyway, at normal priority. The bugs lower the likelihood of theft; they were read from the published version only.
- Unexplained use of a listed credential after 07:00 UTC: open an incident for the affected cloud account or repository.

**Hardening.** Block the IP. Use default-deny egress for build runners, with an allow list of package and source hosts. Prefer short-lived credentials from workload identity to files in a home directory.

## Knowledge

A payload that fails is still an intrusion. Scope rotation by what the process could read, not by what the network log shows left the building.
