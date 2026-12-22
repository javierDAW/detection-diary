# PEAK hunt H2 - Fork pull requests from new accounts that change build entry points

> Limits: based on the public reports by StepSecurity, OX Security, SafeDep and Corgea (December 2026). The reported account was deleted, so its pull request pages may be gone while commits, runs and artifacts remain. The commands were written for this hunt and have not been run against real repositories. No actor attribution is published.

## Prepare

**Hypothesis.** An outside account with little history opened a pull request against one of our repositories that changed a file deciding what the build runs, and closed it quickly, so nobody reviewed the job that it started.

**ATT&CK.** T1677 (Poisoned Pipeline Execution), T1195 (Supply Chain Compromise).

**Data sources.** Pull request list with files; GitHub Actions run history and logs; Vercel / Netlify commit statuses and build logs; notification emails for pull requests (they survive account deletion); `kql/k2_runner_process_payload_scripts_pid1_memory_openssl.kql` and `sigma/01` for self-hosted runners.

**Scope window.** 2026-11-30 to today. The reported pull requests were opened between 18 December 17:52 UTC and 19 December about 17:51 UTC.

**Files that decide what runs.**

| File | Reported use |
|---|---|
| `package.json` scripts | gemini-cli test script; strapi build script |
| `vercel.json` build command | excalidraw |
| `netlify.toml` | material-ui |
| `pyproject.toml` build backend | genesis-world |
| `action.yml` (composite) | gcp-metrics-action (did not run) |
| `CLAUDE.md`, `.claude/settings.json` hooks | ophis (did not run) |

## Execute

1. List fork pull requests that touched those files:

```bash
# Author: Jarmi
# Repeat per repository
gh pr list --repo <add_org>/<add_repo> --state all --limit 300 \
  --search "created:>=2026-11-30" \
  --json number,title,author,createdAt,closedAt,isCrossRepository,headRefOid,files \
  --jq '.[] | select(.isCrossRepository)
        | . as $p
        | [.files[].path | select(test("(^|/)(package\\.json|vercel\\.json|netlify\\.toml|pyproject\\.toml|action\\.ya?ml|CLAUDE\\.md)$|^\\.claude/"))] as $f
        | select(($f | length) > 0)
        | [$p.number, ($p.author.login // "deleted"), $p.createdAt, ($p.closedAt // "open"), $p.headRefOid, ($f | join(" "))] | @tsv'
```

2. Rank the results. Give priority to pull requests closed by their author within minutes, to deleted accounts, and to diffs that add a new script next to the changed command.
3. Check account age and history for the accounts that still exist:

```bash
gh api "users/<add_login>" --jq '[.login, .created_at, .public_repos, .followers] | @tsv'
```

4. Fetch the commit and read it without installing or building anything. Work in a disposable environment:

```bash
git fetch origin "refs/pull/<add_pr_number>/head:hunt-pr-<add_pr_number>"
git diff --stat "origin/<add_default_branch>...hunt-pr-<add_pr_number>"
git log --format='%H %an %ae %cI' "origin/<add_default_branch>..hunt-pr-<add_pr_number>"
```

   The reported commits used the address massimotest2028@proton[.]me.
5. Check the commit out to an isolated folder and scan it with `yara/massimotest2028_fork_pr_ci_secret_theft.yar`. Scan the job logs and extracted artifacts too.
6. For preview builds, look for deployments that failed soon after the commit. The reported scripts ended with exit code 1, and the deploys failed 11 to 43 seconds after the commit. A failed build here does not mean that the attack failed.

## Expected benign

- Dependency bumps and script fixes by regular contributors that touch `package.json` or `pyproject.toml`.
- First-time contributors who close and reopen a pull request after a mistake.
- Security researchers with an agreed scope; confirm it with the repository owner.

## Escalation

- **Suspicious diff, no run or build started:** block the account, keep a copy of the commit, close the exposure found in H1.
- **Suspicious diff and a run or build started:** open an incident. Save logs, artifacts and commit statuses before they expire, then go to H3.
- **Yara or script name hit on a self-hosted runner:** isolate the runner and rebuild it. Do not reuse its work folder or caches.

## Knowledge

Review normally protects the merge, not the build. A pull request that is open for a few seconds can start a job that continues after the pull request is closed. Monitor files that select the build command as closely as the workflow files.
