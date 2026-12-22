# PEAK hunt H3 - Egress to ntfy.sh, public artifacts and credential rotation scope

> Limits: based on the public reports by StepSecurity, OX Security, SafeDep and Corgea (December 2026). Stolen data was encrypted with the attacker's RSA public key, so the content of an artifact or an upload cannot be read back: scope by what the job could reach. Queries and commands have not been run on real telemetry. The OX-reported addresses come from a single source.

## Prepare

**Hypothesis.** A build that ran fork code sent encrypted data out through ntfy.sh, a public Actions artifact or the Actions cache, and credentials that the job could reach are still valid.

**ATT&CK.** T1567 (Exfiltration Over Web Service), T1552.005 (Cloud Instance Metadata API), T1003.007 (Proc Filesystem).

**Data sources.** `kql/k1_runner_egress_ntfy_sh_and_instance_metadata.kql` (self-hosted runners with Defender); `kql/k3_perimeter_logs_ntfy_sh_from_runner_ranges.kql` (proxy / firewall); Suricata sids 3180000001 to 3180000005; `sigma/02` and `sigma/04`; Actions artifact and cache lists; CloudTrail and the audit logs of each secret's provider.

**Blind spots.** GitHub-hosted runners and Vercel / Netlify build containers do not appear in your network telemetry. For those, use build logs and ask the platform provider. The artifact route creates no unusual network traffic at all.

## Execute

1. Run `kql/k1` and `kql/k3` for the scope window after filling in the runner names and subnets. Review rows with `InRunnerRange == true` and uploads (PUT or POST) first.
2. For each hit, match the time with the CI job that was running and with the pull request that started it (H2).
3. List artifacts produced by privileged workflows, and compare name, size and time with a normal run:

```bash
# Author: Jarmi
gh api --paginate "repos/<add_org>/<add_repo>/actions/artifacts?per_page=100" \
  --jq '.artifacts[] | [.id, .name, .size_in_bytes, .created_at, .expired, .workflow_run.id, .workflow_run.head_sha] | @tsv'
```

   Reported examples: `eval-logs-50371152609-1` (812 bytes) in gemini-cli and `nyx-plugin-test-results` (11.7 MB) in genesis-world. Both used the artifact name that the workflow already had, so the name alone is not suspicious.
4. List cache entries written to the default branch by privileged jobs. The gemini-cli payload also wrote a marker to the main-branch cache:

```bash
gh api --paginate "repos/<add_org>/<add_repo>/actions/caches?per_page=100" \
  --jq '.actions_caches[] | [.id, .key, .ref, .size_in_bytes, .created_at] | @tsv'
```

5. Build the rotation list from the job definition, not from the log:

| Credential | Where to look | Owner |
|---|---|---|
| Repository, organization and environment secrets in the job | Workflow file at the commit that ran | Repository team |
| Bot personal access tokens (PATs) and app keys | Same, including other jobs that shared a runner or cache | Repository team |
| Variables exposed to preview builds | Vercel / Netlify project settings | Web team |
| Build platform AWS credentials (STS, role) | Not visible to the customer | Platform provider: ask them |
| Instance role of a self-hosted runner | Cloud account that hosts the runner | Cloud team |

6. Search provider audit logs for use of each credential from the time of the run until its rotation, from addresses outside your runner ranges.

## Expected benign

- Jobs that send build notifications through ntfy.sh on purpose. Confirm the topic name and the owner.
- Developers using ntfy.sh from workstations.
- Cloud agents that query 169.254.169.254 on their normal schedule.
- Artifacts whose size changes because the test suite changed.

## Escalation

- **Fork code ran with a secret in scope:** rotate it now, even without evidence of an upload. Encryption hides the content, so lack of proof is not proof of safety.
- **Upload to ntfy.sh from a runner during a fork build:** open an incident, isolate and rebuild the runner, save proxy and job logs.
- **Suspicious artifact or cache entry:** save a copy as evidence, then delete it. Clear caches that a privileged job may have written.
- **Rotated credential used from an unknown address:** treat it as confirmed misuse and extend the scope to everything that credential can reach.

## Knowledge

Rotating project secrets does not cover credentials that belong to the build platform. A domain block on ntfy.sh is useful on runners, but it would not have stopped the two payloads that used the project's own artifact upload.
