# PEAK hunt H1 - WinServiceCache agent, rewritten Run keys and Defender exclusions (studiogalaktika RMM malware)

> Limits: indicators come from one Cyderes Howler Cell report (2026-12-09). Initial access is unknown, so the hunt starts from install artefacts. Queries were not run on a real estate.

## Prepare

**Hypothesis.** If a host is infected with the custom RMM agent, it has files under `C:\ProgramData\WinServiceCache`, an HKCU Run value pointing there, often a Defender exclusion for that folder, and DNS or web traffic to `studiogalaktika[.]com` or a rotated panel using `/api/agents/heartbeat`.

**ATT&CK.** T1036.005, T1547.001, T1562.001, T1071.001, T1219.

**Data sources.** Defender XDR via `../kql/k1_rmm_agent_hash_path_and_run_key_sweep.kql` and `../kql/k2_studiogalaktika_network_and_api_paths.kql`; Sysmon via `../sigma/01_*`, `../sigma/02_*`, `../sigma/03_*`; proxy logs; Suricata sids 902790001-902790006.

**Baseline.** Approved remote-support tools and their install paths; approved Defender exclusions.

## Execute

1. Run `kql/k1` fleet-wide; any host with two or more signal sources is a priority.
2. Run `kql/k2` and join on device name; a device with both host and network evidence is confirmed.
3. On hosts without EDR, run the PowerShell triage from the README, or with Velociraptor collect `Windows.Sys.Programs`, `Windows.Registry.NTUser` (Run keys) and a glob of `C:\ProgramData\WinServiceCache\**`.
4. Read `appsettings.json` (`Remote:AgentKey`, `ServerUrl`): the server URL shows whether the domain has rotated; add the new domain to blocks and to `kql/k2`.
5. Search proxy logs for `/api/agents/heartbeat` to any host to find rotated panels (Suricata 902790006).

## Act with Knowledge

**Expected benign results.** None for the path, hashes or domain. Generic `/api/agents/heartbeat` traffic can belong to legitimate fleet agents; verify the host and process.

**Escalation criteria.** Any confirmed path, hash or domain hit: isolate, follow the README playbook, and run H2 and H3 on the same host.

**Output.** List of infected hosts, new domains from `ServerUrl`, updated blocklists.
