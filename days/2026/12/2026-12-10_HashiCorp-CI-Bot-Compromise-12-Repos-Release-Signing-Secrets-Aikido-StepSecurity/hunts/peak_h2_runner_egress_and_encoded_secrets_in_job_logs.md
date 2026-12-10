# PEAK hunt H2 - runner egress to paste / tunnel services and encoded secrets printed in job logs

> Limits: derived from the StepSecurity timeline blog (2026-12-08/09), Aikido Security (2026-12-07) and HashiCorp HCSEC-2026-64. Sources publish the exfil IP and ports, the lhr.life hosts, the abuse of webhook.site, the log markers and the encoding tricks (hex via `xxd -p`, base64 chunks), but not verbatim command lines. webhook.site UUID paths are in `../iocs.csv`. Commands not run against a real org.

## Prepare

**Hypothesis.** If an attacker runs a malicious workflow in one of our repos, secrets leave CI either over the network (POST to an attacker IP, webhook.site, or a tunnel such as lhr.life) or through the job log itself, re-encoded so GitHub's masking does not recognise them (hex, base64, chunked `B64:<n>:` lines). Both leave evidence: runner egress logs and downloadable job logs, which on a public repo anyone can read.

**ATT&CK.** T1041 (Exfiltration Over C2 Channel), T1567 (Exfiltration Over Web Service), T1552.001 (Credentials In Files), T1027 (Obfuscated Files or Information).

**Data sources.** Self-hosted runner EDR (Defender XDR) via `../kql/k1_runner_egress_to_campaign_iocs_and_env_dump_processes.kql`; Sigma `../sigma/01_ci_runner_egress_to_hashicorp_bot_campaign_infrastructure.yml` and `../sigma/02_ci_runner_env_or_secret_dump_piped_to_curl_or_hex_encoded.yml`; network sensors with `../suricata/hashicorp_ci_bot_compromise_exfil_infrastructure.rules`; GitHub-hosted runner egress via StepSecurity Harden-Runner (if deployed); job logs scanned with `../yara/hashicorp_ci_bot_compromise_probe_workflow_and_log_markers.yar`.

**Scope window.** 2026-12-05 to today for the campaign IOCs; 30 days for the generic egress baseline.

## Execute

1. Run `kql/k1` for 14 days with `<add_known_runner_hosts>` filled in. Any `ioc_network` row is an incident.
2. Baseline runner egress: list distinct destinations per repo / workflow for 30 days and diff against the allow-list. Paste bins, request catchers and tunnel services (webhook.site, `*.lhr.life`) from a runner are almost never required by a build.
3. Download job logs for workflow runs on non-default branches in the window and scan them:

```bash
# Author: Jarmi
REPO=<org>/<repo>
gh run list -R "$REPO" --limit 500 --json databaseId,headBranch,event,createdAt,conclusion \
  | jq -r '.[] | select(.headBranch != "main") | .databaseId' > runs.txt
mkdir -p logs
while read -r id; do gh run view "$id" -R "$REPO" --log > "logs/$id.log" 2>/dev/null; done < runs.txt
yara -s ../yara/hashicorp_ci_bot_compromise_probe_workflow_and_log_markers.yar logs/
grep -nE 'PROBE6404B:|PROBE_TOTAL:|H0:TESTACC_|=== END PROBE ===|B64:[0-9]+:' logs/*.log | head -50
# Long hex runs printed by a step are a sign of xxd -p of a secret
grep -nE '\b[0-9a-f]{64,}\b' logs/*.log | head -50
```

4. List short-lived artifacts on those runs (`out/sec.json` was uploaded with 1-day retention, no network needed): `gh api /repos/$REPO/actions/runs/<id>/artifacts | jq -r '.artifacts[] | [.name, .size_in_bytes, .expires_at] | @tsv'`.
5. For any matched run, identify the secrets available to that workflow (repo, org and environment secrets) - that is the exposure list.

## Expected results

- Benign: runners talk to package registries, cloud APIs and your own endpoints; job logs show masked `***` values only.
- Suspicious: any hit on 32.197.127.15, the two lhr.life hosts, euploading.com, 154.192.25.245 or 84.75.40.249; webhook.site from a runner; probe markers or long hex / base64 blobs in logs of a run on a throw-away branch; a 1-day artifact named like `sec.json` on such a run.

## False positives

- Integration tests that legitimately call webhook.site to test outbound hooks.
- Build steps that print checksums or signatures (long hex strings) - compare against the step name.

## Action on match

- Delete the affected job logs and artifacts (`gh run delete`), rotate every secret the workflow could read, and revoke any GitHub token minted in that run window.
- Block the IOCs at runner egress and move runners to an explicit egress allow-list.
- Note: `[skip ci]` does not stop external builders such as Vercel; check their deploy logs for the same branch (dev-portal case).

## Knowledge

GitHub masks secrets by exact string match in logs. Any transformation - hex, base64, splitting into chunks - defeats the mask, and on a public repo the log is a public exfiltration channel that needs no network egress at all. Egress control alone does not close that path; log review and secret scope reduction do.
