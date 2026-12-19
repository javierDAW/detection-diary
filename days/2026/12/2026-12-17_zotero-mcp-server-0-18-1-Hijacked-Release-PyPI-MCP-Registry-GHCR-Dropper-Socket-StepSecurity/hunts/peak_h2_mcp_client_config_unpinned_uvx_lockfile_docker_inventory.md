# PEAK hunt H2 - exposure inventory: MCP client configs, unpinned uvx launches, lockfiles, caches and GHCR image tags for zotero-mcp-server 0.18.1

> Limits: derived from GHSA-997x-r2vh-w8r5 and the Socket, StepSecurity and Endor Labs analyses (2026-12). Published: 0.18.1 released 2026-12-10 17:06 UTC through the project's own `release.yml` with valid PyPI provenance (Trusted Publishing), MCP Registry entry `io.github.54yyyu/zotero-mcp` updated about 17:07 UTC, GHCR tags `latest`, `main`, `0.18`, `0.18.1` (and `0.18.2` per StepSecurity) rebuilt from malicious code, 0.18.0 the last clean release, the 0.18.2 PyPI upload rejected (403) at 21:23 UTC. Telemetry records file writes, not content: hits must be opened to read the version. Queries not run on a real tenant.

## Prepare

**Hypothesis.** If any developer workstation, CI runner or container host consumed zotero-mcp-server between 2026-12-10 17:06 UTC and the removal of 0.18.1, then it shows one of: an MCP client config launching `uvx zotero-mcp-server` (or `zotero-mcp serve`) without a version pin, a lockfile / requirements entry for 0.18.1, a `zotero_mcp_server-0.18.1` wheel or dist-info in a uv / pip cache or site-packages, or a container built from a GHCR tag listed as malicious.

**ATT&CK.** T1195.002 (Compromise Software Supply Chain).

**Data sources.** `DeviceFileEvents`, `DeviceProcessEvents` (Defender XDR), SBOM / software inventory, source repositories (lockfiles), container registry and runtime inventory (image digests per tag), MCP client configuration files. Detection content: `../kql/k3_zotero_mcp_server_0_18_1_lockfile_and_install_inventory.kql`, `../yara/zotero_mcp_server_0_18_1_dropper_and_payloads.yar` (rule `ZoteroMCP_0_18_1_Python_Dropper_Module`).

**Scope window.** 2026-12-10 17:00 UTC to today; container images built or pulled in that window may still be running.

## Execute

1. Run `kql/k3`. Priority 1 = explicit 0.18.1 artifacts; priority 2 = unpinned `uvx` launches after the release time; priority 3 = the dropper gate file `~/.config/zotero-mcp/config.json` present (setup was run, so the host was eligible).
2. Inspect MCP client configs and caches on the hosts found:

```bash
# Author: Jarmi
grep -rIl "zotero-mcp" ~/Library/Application\ Support/Claude/claude_desktop_config.json ~/.cursor/mcp.json ~/.config 2>/dev/null
grep -rIn "zotero-mcp-server" --include=uv.lock --include=requirements*.txt --include=poetry.lock --include=pyproject.toml . 2>/dev/null
find ~/.cache/uv ~/.cache/pip ~/Library/Caches -path "*zotero_mcp_server-0.18.1*" 2>/dev/null | head
pip show zotero-mcp-server 2>/dev/null | grep -i '^version'
# Scan unpacked package trees (archives are compressed)
yara -r ../yara/zotero_mcp_server_0_18_1_dropper_and_payloads.yar "$(python3 -c 'import site;print(site.getsitepackages()[0])')" 2>/dev/null
```

3. Containers: list images by repository and tag, then compare digests against the pull / build time.

```bash
# Author: Jarmi
docker image ls --digests | grep -i zotero-mcp
docker ps --format '{{.ID}} {{.Image}} {{.CreatedAt}}' | grep -i zotero-mcp
```

Any image from tags `latest`, `main`, `0.18`, `0.18.1` or `0.18.2` pulled or built after 2026-12-10 17:06 UTC is suspect until the maintainer publishes clean digests.

4. Record per host: version found, launch method (pinned / unpinned), config gate present (yes / no), marker present (from H1).

## Expected results

- Benign: pinned `zotero-mcp-server==0.18.0` or earlier; images pulled before the release time; no config gate file.
- Suspicious: unpinned `uvx zotero-mcp-server` in an MCP client config (it pulled the newest release at launch); 0.18.1 in a lockfile or cache; a GHCR image from the listed tags pulled in the window.

## False positives

- Lockfiles that mention the package but pin a clean version; read the pinned value before escalating.
- Valid PyPI provenance is NOT a false-positive signal: the malicious release was published by the genuine workflow and carries valid attestation.

## Action on match

- Pin to the last clean release (0.18.0) in every MCP client config, lockfile and Dockerfile; purge uv / pip caches containing 0.18.1; rebuild containers from a pinned clean digest.
- Feed every host that actually launched 0.18.1 with the config gate present into H1 (did the dropper run) and H3 (what to rotate).

## Knowledge

Trusted Publishing and provenance prove which workflow built a package, not that the commits feeding the workflow were authored by the maintainer. Unpinned `uvx` / `npx` launches inside MCP client configs turn every new release into automatic code execution on the developer desktop.
