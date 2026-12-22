# PEAK hunt H1 - Workflows and preview builds that run fork code with secrets in scope

> Limits: based on the public reports by StepSecurity, OX Security, SafeDep and Corgea (December 2026). This hunt measures exposure in your own repositories; it does not prove that anyone used it. The commands were written for this hunt and have not been run against real repositories. Text search finds candidates only: each one needs a manual read of the workflow.

## Prepare

**Hypothesis.** At least one of our public repositories has a job that checks out or installs code from a fork pull request while secrets, a write token or cloud credentials are available, or a Vercel / Netlify project that builds fork pull requests automatically with a build command taken from the repository.

**ATT&CK.** T1677 (Poisoned Pipeline Execution), T1195 (Supply Chain Compromise).

**Data sources.** Workflow files on every active branch; GitHub Actions run history; Vercel and Netlify project settings; list of repository and organization secrets (names only).

**Scope window.** Current configuration, plus run history from 2026-11-30 (first reported earlier probing of genesis-world) to today.

**Why workflow_run matters.** Since 2 December 2026 GitHub blocks `pull_request_target` by default in public repositories, and two of the campaign's targets did not start for that reason. The jobs that did run in gemini-cli and genesis-world used `workflow_run`.

## Execute

1. Clone your repositories and list the workflows with a privileged trigger that also touch pull request code or artifacts:

```bash
# Author: Jarmi
# Run from a folder that holds clones of your own repositories
grep -rlE '(pull_request_target|workflow_run)' --include='*.yml' --include='*.yaml' */.github/workflows/ > privileged.txt
while IFS= read -r f; do
  grep -HnE 'head_sha|head\.sha|head\.ref|head_branch|head_repository|refs/pull/|download-artifact' "$f"
done < privileged.txt
```

2. In each candidate, check whether a later step runs code from the checkout, and which secrets are in scope:

```bash
while IFS= read -r f; do
  grep -HnE 'npm (ci|install|run|test)|pnpm|yarn|uv (pip|sync|run)|pip install|make |docker build|uses: \./|secrets\.|permissions:|upload-artifact|actions/cache' "$f"
done < privileged.txt
```

3. Read the gate conditions. A run title, a label or a branch name is not an access control: the genesis-world job was gated on run titles that started with "Ready.", and the author of a pull request chooses its title.
4. Check composite actions called with `uses: ./` and AI agent steps. The ophis and gcp-metrics-action pull requests targeted `CLAUDE.md`, `.claude/settings.json` hooks and `action.yml`.
5. List recent `workflow_run` executions for the candidates:

```bash
gh run list --repo <add_org>/<add_repo> --event workflow_run --limit 200 \
  --json databaseId,displayTitle,workflowName,headBranch,headSha,createdAt,conclusion
```

6. For every Vercel and Netlify project connected to a public repository, record: does it build fork pull requests without approval, where does the build command come from (project settings or repository file), and which variables are exposed to preview builds.

## Expected benign

- `workflow_run` jobs that only comment, label or read results, without checking out pull request code.
- Jobs that check out the head commit but only parse it as data, with no install, build or test step.
- Preview projects that require approval for forks and expose no secrets to previews.

## Escalation

- **Exposed, no fork run found:** fix as a high-priority change. Move the untrusted step to `pull_request` without secrets, set build commands in the project settings, and require approval for fork builds.
- **Exposed and a fork run exists:** continue with H2 for that pull request and treat every secret in the job as disclosed until the diff and the log show otherwise.
- **Marker found in a log or artifact** (`yara/`): open an incident and go to H3.

## Knowledge

The trigger name alone does not decide the risk. The dangerous combination is untrusted code, an execution step and a secret in the same job. Installing a package is an execution step: npm scripts and Python build backends run code. Preview builds have the same problem without any workflow file.
