# PEAK hunt H3 - VS Code, Cursor, Discord and GitHub Desktop restart hooks, and fake-recruiter lure artifacts

> Limits: derived from The Hacker News and Aviatrix (2026-11-26) citing Apiiro, OpenSourceMalware and SafeDep. Apiiro states /0x/cls plants itself in VS Code, Cursor, Discord and GitHub Desktop so it restarts with them, but the exact files modified were not published. The lure names (accurasofthire[.]com, huntrole[.]org, VS Code extension huntrole.assessment-tool, fake font files fa-solid-400.woff2 / fa-solid-500.woff2, VS Code auto-run tasks) are public. Commands not run on real telemetry.

## Prepare

**Hypothesis.** If the PolinRider /0x/cls stage ran on a developer workstation, then a node or python process wrote into the application or extension directories of VS Code, Cursor, Discord or GitHub Desktop so the implant restarts with the app; and if the developer was approached through the fake-recruiter track, then the host resolved accurasofthire[.]com or huntrole[.]org, installed the extension huntrole.assessment-tool, ran a one-line curl installer, or holds fa-solid-400.woff2 / fa-solid-500.woff2 files outside a web project.

**ATT&CK.** T1546 (Event Triggered Execution - app-restart hooks), T1566.002 (Spearphishing Link), T1204.002 (Malicious File), T1195.001 (Compromise Software Dependencies and Development Tools), T1555 (Credentials from Password Stores).

**Data sources.** Defender XDR `DeviceFileEvents` (`kql/k3_app_restart_persistence_and_lure_artifacts.kql`), DNS logs (`sigma/04_dns_query_polinrider_fake_recruiter_domains.yml`), endpoint file listings of editor and app profile folders.

**Scope window.** 60 days, developer and contractor workstations, including personal devices used for job interviews when policy allows.

## Execute

1. Run `kql/k3`; triage `huntrole-extension` and `fake-font-file` rows first, then `app-restart-hook-write`.
2. Run `sigma/04` against DNS logs; correlate with any `curl ... | sh` or `curl ... | bash` in shell history within the same hour.
3. On suspect hosts, enumerate editor extensions, auto-run tasks and recently modified app files.

```bash
# Author: Jarmi
# Extensions and auto-run tasks (VS Code and Cursor)
ls -la ~/.vscode/extensions ~/.cursor/extensions 2>/dev/null | grep -i huntrole
find ~ -path '*/.vscode/tasks.json' -newermt '2026-10-01' -exec grep -l '"runOn"[[:space:]]*:[[:space:]]*"folderOpen"' {} + 2>/dev/null
# Fake font files outside node_modules / web assets
find ~ -type f \( -name 'fa-solid-400.woff2' -o -name 'fa-solid-500.woff2' \) -not -path '*/node_modules/*' 2>/dev/null
# Recently modified files in app folders that relaunch with the app
find ~/.config/Code ~/.config/Cursor ~/.config/discord "$HOME/.config/GitHub Desktop" \
     ~/Library/Application\ Support/{Code,Cursor,discord,GitHub\ Desktop} \
     -type f -newermt '2026-10-01' \( -name '*.js' -o -name '*.json' \) 2>/dev/null | head -100
```

```powershell
# Author: Jarmi
$roots = "$env:APPDATA\Code","$env:APPDATA\Cursor","$env:APPDATA\discord","$env:LOCALAPPDATA\GitHubDesktop","$env:USERPROFILE\.vscode\extensions"
Get-ChildItem $roots -Recurse -File -Include *.js,*.json -ErrorAction SilentlyContinue |
  Where-Object { $_.LastWriteTime -gt (Get-Date '2026-10-01') } |
  Select-Object FullName, LastWriteTime, Length | Sort-Object LastWriteTime -Descending | Select-Object -First 100
```

4. Scan any suspect JavaScript with `yara/polinrider_generic.yar` (dead-drop wallets, helloipbot!! marker, /0x/ paths).

## Expected results

- Clean: app and extension files written only by the app's own updater or the editor's extension host; no huntrole extension; Font Awesome webfonts only inside web projects (genuine solid weight is fa-solid-900.woff2).
- Suspicious: node/python writing JavaScript into Discord or GitHub Desktop resources; a folderOpen auto-run task in a repository received from a recruiter; the huntrole.assessment-tool extension.

## False positives

- Developers building or patching Discord / VS Code clients locally.
- Web projects that vendor custom-named icon fonts.

## Action on match

- Remove the extension and the modified app files, reinstall the apps from vendor sources, and treat browser and wallet credentials on the host as stolen (T1555): rotate them from a clean device.
- Block accurasofthire[.]com and huntrole[.]org; brief recruiting-exposed staff on fake camera-check and take-home-assignment lures.
- Pivot to H1 for any repository the developer pushed to after the infection date.

## Knowledge

Developer tools are persistence surfaces: editors, chat clients and Git GUIs auto-update, auto-start and run unsigned JavaScript from the user profile, so a write by a plain node process into their folders survives reboots without touching classic autoruns. The fake-recruiter and the poisoned-repository tracks converge on the same goal: code execution on a machine that holds source-code push rights.
