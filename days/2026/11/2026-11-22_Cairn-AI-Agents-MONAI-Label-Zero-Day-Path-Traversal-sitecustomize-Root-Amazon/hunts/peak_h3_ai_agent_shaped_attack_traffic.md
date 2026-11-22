# PEAK hunt H3 - AI-agent-shaped attack traffic: bursty enumeration, many failures, then a success

## Prepare

**Hypothesis.** If an autonomous agent framework such as Cairn is pointed at our address space, then a single source (or a small set behind a proxy) produces long, sequential, high-cadence sessions: systematic API mapping, many failed exploitation attempts across different techniques against co-located services, and credential sprays, sometimes followed by a narrow successful request pattern. Amazon Threat Intelligence (2026-11-20) describes such sessions: about 11 minutes from API mapping to arbitrary file write on MONAI Label; about 16 hours and 148 sequential actions against an unauthenticated Redis (replication abuse, scripting-sandbox escape, config writes, memory corruption) that failed; a Log4Shell injection attempt against another service on the same host; SSRF through a co-located Qdrant instance to map internal Docker topology followed by PostgreSQL and SSH credential sprays; and more than 30,000 SSH credential combinations built from about 80 usernames collected from public university sources, against a GPU server, admin dashboard, network storage, VPN and campus portal. All of those except the MONAI Label path failed.

**ATT&CK.** T1595.002 (Vulnerability Scanning), T1190 (Exploit Public-Facing Application), T1110.003 (Password Spraying), T1110.001 (Password Guessing), T1589.003 (Employee Names), T1046 (Network Service Discovery).

**Data sources.** Reverse-proxy and web server access logs, firewall / NetFlow (`CommonSecurityLog`), `DeviceNetworkEvents` inbound connections (`kql/k3`), Redis logs (`MONITOR` is too heavy; use slowlog and the log file), Qdrant and PostgreSQL logs, `sshd` auth logs (`/var/log/auth.log`, `/var/log/secure`, journald), VPN and portal authentication logs.

**Scope window.** 90 days, plus 2026-09-08 to 2026-09-10 for the two IPs published by Amazon (142.4.98.145, 142.4.107.34; role not stated).

## Execute

1. Per-source cadence: for each external source, count requests per minute against research hosts and keep sources that sustain dozens of requests per minute for long sessions (`kql/k3` part 2; adjust `perMinuteThreshold`).
2. Shape of the session: within one source, look for breadth (many distinct URIs or ports) followed by depth (repeated variants of one request), and for a shift from 4xx/5xx to 2xx on an upload or write path. Path traversal sequences in the URI are a weak supporting signal (`sigma/03`, suricata sid 9152001 and 9152002).
3. Co-located service abuse from the same source or the same internal pivot:

```bash
# Author: Jarmi
# Redis: replication and config abuse attempts (unauthenticated instances log commands only if configured; check slowlog and the server log).
redis-cli SLOWLOG GET 128 | grep -iE 'SLAVEOF|REPLICAOF|MODULE|CONFIG|EVAL'
# SSH spray: many usernames from one source.
journalctl -u ssh -u sshd --since '-90 days' | grep -E 'Invalid user|Failed password' | awk '{for(i=1;i<=NF;i++) if($i=="from") print $(i+1)}' | sort | uniq -c | sort -rn | head
# Log4Shell probes in any access log.
grep -RiE '\$\{(jndi|lower|upper|env)' /var/log/nginx /var/log/apache2 2>/dev/null | head
```

4. SSRF pivot: Qdrant or other internal services issuing requests to internal Docker addresses or metadata endpoints, followed by PostgreSQL or SSH authentication failures from an internal source.
5. Correlate sources from steps 1 to 4 with the two published IPs and with each other (same autonomous system, same proxy exit). Any source that appears in more than one of the failed-technique families above is a strong agent-campaign candidate.

## Expected results

- Normal: commodity scanners with short, shallow sessions and low per-target depth.
- Agent-shaped: long sessions from one source touching several services in sequence, many technique families tried and abandoned, username lists that mirror public staff or student directories.

## False positives

- Authorised penetration tests and red-team engagements (including those that use AI agents), research security scanners, load tests.

## Action on match

- Block the source and its proxy exits at the perimeter, but assume the operator rotates infrastructure; the durable fix is removing the exposure (authentication on Redis, Qdrant, MONAI Label; no internet-facing SSH with password authentication; MFA on VPN and portal).
- If any step succeeded, pivot to H2 on the affected host.
- Disable password authentication for SSH where possible and lock out sprayed accounts; review public directories that leak usernames.

## Knowledge

AI agents do not need new tradecraft to be effective: they lower the cost of trying many old techniques patiently and in sequence. That persistence is itself a signal: request cadence, breadth of failed techniques from a single source, and session length are behaviour-based detections that survive infrastructure rotation better than IP lists.
