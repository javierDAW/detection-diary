# PEAK hunt H1 - rewritten, force-pushed commits with preserved author metadata and padded build-config loaders

> Limits: derived from The Hacker News and Aviatrix (2026-11-26) citing Apiiro and SafeDep. The rewrite technique (author, message and date preserved, payload folded into the tip commit, force-pushed with the developer's own credentials), the hiding spots (small utils package, conftest.py, code after hundreds of spaces in a build config) and the PR variant (payload on a branch for 30-40 minutes, then force-pushed away) are public. Loader file names beyond conftest.py and hashes were not published. Commands not run against a real estate.

## Prepare

**Hypothesis.** If a developer account or token in the organization was stolen by PolinRider, then at least one already-pushed commit on an internal or public repository was rewritten and force-pushed: the author date and message stayed the same, but the committer date moved forward, the commit hash changed, and the new tree adds code hidden after hundreds of spaces in a build or test config (or a new conftest.py / utils module) that references an Ethereum wallet or the /0x/cls and /0x/ls paths.

**ATT&CK.** T1195.002 (Compromise Software Supply Chain), T1070 (Indicator Removal - history rewriting), T1059.007 (JavaScript), T1059.006 (Python).

**Data sources.** Local clones and server-side reflogs; GitHub audit log / push events (force pushes, `forced: true`); `yara/polinrider_generic.yar`; `sigma/01_node_interactive_spawned_by_build_test_or_ide.yml` for the build-time execution that follows.

**Scope window.** Pushes since 2026-10-01 (Apiiro counts 2,040 repositories pushed between Oct 27 and Nov 6 2026), all repositories the organization owns plus every third-party repository vendored or built in CI.

## Execute

1. Pull GitHub audit-log push events with `forced=true` on default branches and on PR branches that were force-pushed within one hour of creation (PR variant).
2. In each candidate clone, list commits whose committer date is far later than the author date, and compare the remote tip with the local reflog.
3. Search the full history (including dangling objects) for dead-drop markers and padded lines.

```bash
# Author: Jarmi
# 1) author date vs committer date drift on the last 200 commits of every ref
git log --all -n 200 --format='%H|%an|%ad|%cd|%s' --date=unix |
  awk -F'|' '{ d=$4-$3; if (d > 86400) print d"s drift", $1, $2, $5 }'
# 2) what the local reflog had before the forced update
git reflog show --date=iso origin/HEAD | head -20
git fetch --all && git log --oneline HEAD@{1}..origin/HEAD
# 3) history search for markers (also reaches commits that were force-pushed away if still reachable locally)
git log --all -p -S 'helloipbot' --oneline
git log --all -p -G '/0x/c?ls' --oneline
git log --all -p -G 'eth_get|0xa322E5f3|0x1eEf0849|0x3b157441' --oneline
# 4) lines with 200+ spaces followed by code in config/test files at HEAD
git ls-files | grep -E '(conftest\.py|config\.(js|cjs|mjs|ts)|package\.json|setup\.py|pyproject\.toml|utils)' |
  xargs grep -nE ' {200,}[^ ]' 2>/dev/null
# 5) YARA over the working tree
yara -r -s yara/polinrider_generic.yar .
```

4. For any hit, compare `git cat-file -p <old_sha>` with the rewritten commit: same author line and message, different tree, is the signature of the technique.
5. Pivot to H2 on every host and CI runner that built or tested the repository after the forced push.

## Expected results

- Clean: force pushes only on personal feature branches, with committer and author dates close together and no padded lines.
- Suspicious: a default-branch force push where the rewritten tip keeps the original author, date and message, and the diff adds a conftest.py, a small utils module or a line padded with hundreds of spaces.

## False positives

- Legitimate `git rebase` / `git commit --amend` workflows (committer date moves, but the change is visible and reviewed).
- Minified or generated assets with long whitespace runs (exclude build output directories).

## Action on match

- Revoke the developer's GitHub tokens, SSH keys and sessions; rotate every secret reachable from that account and from CI on the affected repository.
- Restore the pre-rewrite commit from a trusted clone or the reflog; protect the branch (block force pushes, require signed commits).
- Treat every machine that ran `npm run build`, `pytest` or opened the folder in VS Code after the push as potentially compromised (H2, H3).

## Knowledge

A commit hash covers author, committer and tree, so a rewrite that preserves author metadata still changes the hash and the committer date. History is only tamper-evident if someone keeps an old copy: reflogs, mirrors and audit logs of forced pushes are the evidence. Padding code with hundreds of spaces defeats casual review because editors and web diffs do not wrap the line.
