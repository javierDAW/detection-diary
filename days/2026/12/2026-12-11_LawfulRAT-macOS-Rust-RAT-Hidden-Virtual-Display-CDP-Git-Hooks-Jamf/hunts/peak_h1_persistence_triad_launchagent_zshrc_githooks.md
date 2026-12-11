# PEAK hunt H1 - LawfulRAT persistence triad: com.apple.updateservice LaunchAgents, ~/.zshrc append, ~/.githooks with global core.hooksPath

> Limits: derived from Jamf Threat Labs (2026-12-07) and BleepingComputer (2026-12-08). Jamf publishes file names, plist labels and keys, the hook names and the global `core.hooksPath` change, but NOT the verbatim `.zshrc` line or how `~/.gitconfig` is written (git CLI vs direct file write). No victim count, delivery page or attribution is published. Commands below are standard macOS tooling and were not run against a live infection.

## Prepare

**Hypothesis.** If a macOS user in our fleet ran the trojanised `SystemInstall.app` (TradingView-style icon, ad-hoc signed, not notarized, opened via "Open Anyway"), the host will carry three independent persistence legs that survive the removal of any single one: two user LaunchAgents named `com.apple.updateservice.plist` and `com.apple.updateservice.repair.plist`, a line in `~/.zshrc` that starts `core` in the background with `& disown`, and `~/.githooks/{post-checkout,pre-commit,post-merge}` activated by a global `core.hooksPath`. Developer workstations are the priority population (git hooks fire on every checkout / commit / merge).

**ATT&CK.** T1543.001 (Launch Agent), T1546.004 (Unix Shell Configuration Modification), T1546 (Event Triggered Execution - git hooks), T1036.005 (Match Legitimate Name or Location), T1553.001 (Gatekeeper Bypass - user override).

**Data sources.** MDE for macOS `DeviceFileEvents` / `DeviceProcessEvents` (KQL `../kql/k1_lawfulrat_persistence_triad_launchagent_zshrc_githooks.kql`), Sigma `../sigma/01_lawfulrat_launchagent_com_apple_updateservice_plist_created.yml` and `../sigma/02_lawfulrat_git_global_core_hookspath_set_to_githooks.yml`, Jamf Protect / ESF `NOTIFY_CREATE` + `btm_launch_item_add` events, YARA `../yara/lawfulrat_macos.yar` (rule `LawfulRAT_Persistence_Text_Artefacts`) over collected home-directory text files.

**Scope window.** 2026-09-01 (relay domains registered early September 2026) to today; agent executable created 2026-11-26.

## Execute

1. Fleet query for the plist names and staging directory (EDR or MDM script):

```bash
# Author: Jarmi
for h in /Users/*; do
  ls -la "$h/Library/LaunchAgents/com.apple.updateservice"*.plist 2>/dev/null
  ls -la "$h/Library/Application Support/com.apple.updateservice/" 2>/dev/null
  ls -la "$h/.githooks/" 2>/dev/null
done
```

2. Inspect the plists and confirm the labels / keys Jamf documents (`RunAtLoad`, `KeepAlive` -> `SuccessfulExit false`, `StartInterval 300`):

```bash
# Author: Jarmi
plutil -p ~/Library/LaunchAgents/com.apple.updateservice.plist
plutil -p ~/Library/LaunchAgents/com.apple.updateservice.repair.plist
launchctl print gui/$(id -u)/com.apple.updateservice 2>/dev/null | head -40
```

A restored plist that contains the literal strings `$LABEL` / `$EXE` is a fingerprint of the buggy `.repair` script (quoted `'PLIST_EOF'` heredoc).

3. Check the shell rc and git configuration:

```bash
# Author: Jarmi
grep -n 'com.apple.updateservice' ~/.zshrc ~/.zprofile ~/.bash_profile 2>/dev/null
git config --global --get core.hooksPath
grep -l 'com.apple.updateservice' ~/.githooks/* 2>/dev/null
```

4. Hash and verify signatures of anything under the staging directory: `shasum -a 256 ~/Library/Application\ Support/com.apple.updateservice/*` and `codesign -dvv .../core 2>&1 | grep -E 'Identifier|TeamIdentifier|Signature'` (expect `Identifier=com.apple.tradingview.f2ad7be9`, `Signature=adhoc`, no Team ID; universal agent sha256 `10ac82920e7ade71c8b9d654073a968386ae5117b9c9b85ea783c9c1f6214fb5`). Note: the `.repair` hash varies per user.
5. Run KQL k1 for the whole fleet; prioritise devices with two or more legs.

## Expected results

- Benign: no `com.apple.*` plist in any user `~/Library/LaunchAgents`; `core.hooksPath` unset or pointing to a repo-managed path (husky, pre-commit); `.zshrc` writes only from editors, Homebrew or dotfile managers.
- Suspicious: any `com.apple.updateservice*` user LaunchAgent; a global `core.hooksPath` of `~/.githooks` whose hooks execute a binary in Application Support and `exit 0`; a `.zshrc` line ending in `& disown` that starts a binary outside Homebrew / user bin paths.

## False positives

- Developers who keep personal global hooks in `~/.githooks` (common dotfile pattern) - the hook content will not reference Application Support.
- Third-party software that wrongly names its agent `com.apple.*` (rare; verify signature and Team ID).

## Action on match

- Isolate the host. Collect the three legs, the staging directory, `~/Library/Updates` (staging / keylogger output) and the unified log before cleanup.
- Remove in this order: `launchctl bootout` both agents, delete `.repair` first (it re-creates the plist every 300 s), then plists, `core`, `hlp`, `.lock`, the `.zshrc` line, `~/.githooks` and the global `core.hooksPath`.
- Treat every credential on the host as stolen (browsers, keychain, password managers, wallets, `~/.ssh`, `~/.aws`, `~/.npmrc`, `~/.docker`, `~/.kube`, `.env` files) and continue with H2 and H3.

## Knowledge

Redundant persistence is designed so that deleting the visible LaunchAgent is not enough. Hunt the set, not the single artefact, and remove the self-healing component first. Git hooks are an under-monitored persistence surface on developer Macs.
