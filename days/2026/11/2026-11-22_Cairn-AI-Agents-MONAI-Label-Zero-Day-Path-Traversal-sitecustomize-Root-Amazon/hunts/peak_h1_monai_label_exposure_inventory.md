# PEAK hunt H1 - where does MONAI Label run, is it reachable, and does it run without authentication or as root?

## Prepare

**Hypothesis.** If the organisation runs MONAI Label 0.8.5 or earlier in its default configuration (no login) and the server is reachable from untrusted networks, then it is exposed to the path traversal in the file upload/storage code (GHSA-qc22-rmgc-vg94; The Hacker News cites CVE-2026-133968, CVSS 9.8) that Cairn AI agents found and exploited against East Asian universities in September 2026. A server running as root turns arbitrary file write into root code execution, as in the Cairn intrusion.

**ATT&CK.** T1190 (Exploit Public-Facing Application), T1046 (Network Service Discovery, defender side for inventory), T1078 (Valid Accounts - absent because no login is required).

**Data sources.** Software inventory (Defender Vulnerability Management, osquery, SBOMs), `pip list` / conda environments on research and GPU hosts, listening sockets, firewall and cloud security-group rules, external attack-surface scans, process command lines (`monailabel start_server ...`).

**Scope window.** Current state, plus process and network history back to 2026-09-01 for hosts that turn out to be exposed.

## Execute

1. Find installations and versions:

```bash
# Author: Jarmi
# Every Python environment on the host (system, venvs, conda) - read package metadata without starting the server.
find / -type d -name 'monailabel-*.dist-info' 2>/dev/null
for py in $(command -v python3) /opt/conda/bin/python /opt/*/venv*/bin/python; do [ -x "$py" ] && "$py" -m pip list 2>/dev/null | grep -i '^monailabel'; done
conda list 2>/dev/null | grep -i monailabel
```

2. Find running servers, their account and listening ports:

```bash
# Author: Jarmi
ps -eo user,pid,ppid,lstart,cmd | grep -i '[m]onailabel'
ss -lntp | grep -i python
```

3. Check exposure: listening on `0.0.0.0` / public interfaces, security groups or firewall rules allowing internet or broad campus ranges, presence in external attack-surface results.
4. Check authentication: confirm whether login/authentication is enabled in the deployment configuration (the default is no login).
5. Check the build: confirm whether the deployed code includes the 2026-10-19 fix (PR 1915). No released PyPI package contains it (latest PyPI release is 0.8.5), so a plain `pip install monailabel` is still vulnerable; only a source build from after the fix is.
6. Run `kql/k3` for inbound connections from untrusted ranges and for the two published IPs.

## Expected results

- Ideal: MONAI Label only on internal segments, authentication enabled, service account not root, source build with the fix.
- Exposed: version 0.8.5 or earlier from PyPI, no login, reachable from the internet or broad networks, running as root.

## False positives

- Lab or teaching instances deliberately exposed on an isolated network (still vulnerable; document and constrain).

## Action on match

- Immediately restrict network access (allow-list trusted clients or put it behind an authenticating reverse proxy), enable authentication, move the service to a dedicated unprivileged account.
- Treat exposed hosts as potentially compromised: run H2 (startup files and training jobs) and the `kql/k1`, `kql/k2` lineage queries before returning them to service.
- Track a build that includes the 2026-10-19 fix until a fixed release is published.

## Knowledge

A medical-imaging annotation server is research tooling, often installed by a lab rather than IT, and often on GPU hosts with broad access to datasets. Inventory is the control that fails first: the Cairn agents found and exploited the bug faster than a patch cycle could react, and there was no fixed package to install.
