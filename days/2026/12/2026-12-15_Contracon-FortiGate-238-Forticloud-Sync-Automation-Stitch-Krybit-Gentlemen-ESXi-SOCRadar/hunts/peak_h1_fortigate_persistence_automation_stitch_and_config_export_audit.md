# PEAK hunt H1 - FortiGate persistence through the "Automatically Syncing" Automation Stitch, forticloud-sync super_admin, webhook exfil and config export audit

> Limits: derived from SOCRadar "Contracon ransomware, The Gentlemen, Krybit" (2026-12-10), BleepingComputer coverage (2026-12-10) and, as background, Forescout's Mora_001 report (2025-03). Initial access to the 238 FortiGate devices is UNKNOWN; CVE-2024-55591 / CVE-2025-24472 are only suspected because the backdoor account names match Mora_001. The source publishes object NAMES (stitch "Automatically Syncing", trigger "Forticloud-Sync", account "forticloud-sync", stitches "exfil-config" and "add-admin-user", address object "PENTEST_SRC", webhook host 109.104.134.209 path /exfil) and BEHAVIOUR (daily 15:30 schedule; aggressive variant one hour after any admin config change) but NOT the exact FortiOS CLI script, the static password, the webhook request format, or FortiOS log IDs. Field names used below (logid, action, cfgpath, user, ui, srcip) are assumed standard FortiOS event-log keys - verify against your firmware and connector. Queries not run on real telemetry.

## Prepare

**Hypothesis.** If a FortiGate in our estate was one of the devices harvested by the Contracon affiliate (316 admin session cookie jars from 238 devices, 60 configs exported), then its running configuration contains an automation stitch, trigger or action that recreates a super_admin account (named forticloud-sync or similar) on a schedule or after admin changes, and/or posts configuration to an external webhook; its logs show a configuration backup made by that account and admin GUI logins (/logincheck) from outside the management baseline.

**ATT&CK.** T1136.001 (Create Account: Local Account), T1098 (Account Manipulation), T1078 (Valid Accounts), T1133 (External Remote Services), T1555 (Credentials from Password Stores - ENC secrets in exported configs), T1041 (Exfiltration Over C2 Channel).

**Data sources.** FortiGate running configuration (CLI or FortiManager revision history); FortiOS event logs (system/admin, config change, automation) forwarded to Sentinel `CommonSecurityLog` or `Syslog` (`kql/k1_fortigate_forticloud_sync_stitch_persistence_and_config_export.kql`); perimeter flow logs for 109.104.134.209 (`kql/k3`, `suricata` sids 915010003 / 915010004); FortiAnalyzer if present.

**Scope window.** Since 2025-01-01 for configuration objects (Mora_001 used the same forticloud-sync pattern in early 2025); log review at least 2026-09-01 to today (staging server active 2026-10-03..07).

## Execute

1. Configuration audit on every FortiGate (read-only commands; verify output format on your firmware, and prefer running them from a trusted management station or FortiManager script):

```text
# Author: Jarmi
show system admin
show system automation-stitch
show system automation-trigger
show system automation-action
```

   Look for: any admin named `forticloud-sync`, `forticloud-tech`, `fortigate-firewall`, `adnimistrator` (misspelled), or any unexpected `super_admin` profile holder; a stitch named "Automatically Syncing" or stitches "exfil-config" / "add-admin-user"; a trigger named "Forticloud-Sync" (its description copies Fortinet support wording - do not trust the description) or any scheduled trigger firing daily at 15:30 or reacting to config changes; actions of CLI-script type that contain `config system admin`, and actions of webhook type pointing to any external host (published: 109.104.134.209, path /exfil).
2. Search the configuration for the address object `PENTEST_SRC` and for WAN-facing `allowaccess` that includes https, ssh, snmp or the FortiManager protocol where policy says it should be off (the aggressive variant re-enables them).
3. VPN users: compare SSL-VPN / IPsec local users with the directory - Mora_001 created users that mimic real users with a trailing digit.
4. Run `kql/k1` for 90 days. Part A (published names) is high confidence; Part B/C are heuristics - review configuration changes under system.admin and system.automation-* and every configuration backup by an account outside `<add_known_backup_admins>`.
5. Run `kql/k3` Part C and the Suricata rules against perimeter logs: any flow from a FortiGate interface to 109.104.134.209.
6. Pull FortiManager revision diffs (or saved backups) and grep offline:

```bash
# Author: Jarmi
grep -nE 'forticloud-sync|Automatically Syncing|Forticloud-Sync|exfil-config|add-admin-user|PENTEST_SRC|forticloud-tech|fortigate-firewall|adnimistrator|109\.104\.134\.209' backups/*.conf
# Exported configs from the actor carry the exporting account in the header (example published: user=forticloud-sync on FGT80F-7.0.18)
grep -n '^#config-version' backups/*.conf
```

## Act

**Success criteria.**
- Benign: no published names; every super_admin maps to a named person; no automation action re-creates admins or posts to an external webhook; backups only by known accounts/IPs.
- Malicious: any published object name, or a CLI-script action that creates/restores an admin, or a webhook to an unknown external host.

**False positives.** Legitimate FortiCloud features use similar wording; MSP automation stitches that send webhooks to ticketing systems (baseline by destination); scheduled backup jobs.

**Escalation / action on match.**
- Treat the device as fully compromised: all secrets in the config are exposed (the actor's fg_decrypt_74.py decrypts ENC values with static FortiOS keys - assume VPN, LDAP and admin secrets are known).
- Before removing objects, save the running config and logs for evidence. Then delete the stitch, trigger and action TOGETHER and only then the account - removing the account first lets the stitch restore it (daily, or one hour after the next admin change in the aggressive variant).
- Rotate every secret in the config (LDAP bind, RADIUS, VPN PSKs, local users, admin passwords), invalidate admin sessions (APSCOOKIE / ccsrftoken jars were harvested), restrict admin access to a management network, upgrade FortiOS.
- Pivot to H2/H3: 9 of 65 identified organisations were breached beyond the firewall (6 internal compromise).

## Knowledge

Firewall persistence lives in configuration, not on a filesystem EDR can see: audit automation objects as code. A self-healing admin account defeats "delete the account" remediation - always remove the mechanism before the artifact. Config export equals credential theft when secrets are encrypted with static keys.
