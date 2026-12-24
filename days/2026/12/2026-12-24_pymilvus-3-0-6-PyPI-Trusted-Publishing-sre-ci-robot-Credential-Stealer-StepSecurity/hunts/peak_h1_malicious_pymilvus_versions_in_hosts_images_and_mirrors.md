# PEAK hunt H1 - Malicious pymilvus versions in hosts, lock files, images and mirrors

> Limits: based on StepSecurity (2026-12-22) and follow-up vendor reports. Affected: pymilvus 3.0.6 (PyPI) and 3.1.0rc122 (TestPyPI). Last clean version: 3.0.5. Commands not run on real affected systems.

## Prepare

**Hypothesis.** If one of our developers, build jobs or images resolved pymilvus on 2026-12-22 between about 07:06 UTC (TestPyPI) or 07:24 UTC (PyPI) and 07:59 UTC, a malicious copy is still present in an environment, lock file, image layer or package mirror, even though PyPI removed it.

**ATT&CK.** T1195.002.

**Data sources.** Source repositories (lock and requirements files), package mirror and proxy logs, container registry, CI job logs, `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceTvmSoftwareInventory`. Content: `sigma/02`, `kql/k2`, `yara/pymilvus_306_credential_stealer_2026.yar`.

**Scope window.** 2026-12-22 06:59 UTC to today. Mirrors and image caches can serve the files long after removal.

## Execute

**Method.**

1. Run `kql/k2`. Treat an empty `DeviceTvmSoftwareInventory` branch as "not covered", not as "clean".
2. Search source trees and lock files:

```bash
# Author: Jarmi
grep -rnIi -A3 -E 'pymilvus' <add_source_root> \
  --include='requirements*.txt' --include='poetry.lock' --include='uv.lock' --include='Pipfile.lock' --include='pyproject.toml' --include='environment*.yml' \
  | grep -E '3\.0\.6|3\.1\.0rc122'
# Lock files that record hashes
grep -rnIE 'cb09b05151f251c0daa552122b8e9a61922ff305102dc9ffdd46d9973daaed8d|c85afda291f2f942f4d6972b7085cfd04837abcb6c377c01f8c2f8b5096d98ab' <add_source_root>
```

3. Check environments. Do NOT run `import pymilvus` or `python -c "import pymilvus; print(pymilvus.__version__)"`: importing is what starts the stealer. Read metadata instead:

```bash
# Author: Jarmi
python3 -m pip show pymilvus 2>/dev/null | grep -E '^(Name|Version|Location|Required-by)'
find / -xdev -type d \( -name 'pymilvus-3.0.6.dist-info' -o -name 'pymilvus-3.1.0rc122.dist-info' \) 2>/dev/null
find / -xdev -type f -path '*/pymilvus/__init__.py' -exec sha256sum {} + 2>/dev/null | grep 4a15afd2e627763b22d9ccba980d8a48a32ed7169dad4df7148dab0f1e5b8bef
find / -xdev -type f -path '*/pymilvus/__init__.py' -exec grep -lE 'Supply chain injection: pymilvus package|131\.162\.125\.176' {} + 2>/dev/null
```

4. Check images without starting their normal entry point:

```bash
# Author: Jarmi
docker create --name pymilvus_check <add_image>
docker export pymilvus_check | tar -tf - | grep -E 'pymilvus-(3\.0\.6|3\.1\.0rc122)\.dist-info'
docker rm pymilvus_check
```

5. Query the internal mirror or proxy for both versions. List every client that downloaded them, with the time.
6. For each hit, decide installed-only or imported. Look for the job or service that loads pymilvus after the install, and for compiled files in `pymilvus/__pycache__`. pip compiles files at install time, so a `.pyc` alone does not prove an import.

## Act

**Expected benign.** Version 3.0.5 and earlier; lock files updated by a bot and reverted before any build; analyst copies; text in advisories and tickets that names 3.0.6.

**Escalation.**
- Malicious version present and imported, or import cannot be ruled out: go to H2 and rotate the credentials that host or job could read.
- Present but proven never imported: remove, rebuild and record the evidence. No rotation is strictly required, but it is cheap insurance on CI runners.
- Copy in a mirror: purge it, then list its clients before closing.

**Hardening.** Pin `pymilvus==3.0.5`, install with `pip install --require-hashes`, rebuild images from clean caches, and hold new releases for a minimum age before they enter the mirror.

## Knowledge

Removal from PyPI ends new infections from PyPI only. Lock files, mirrors and image layers keep their own copy, and each has a different owner.
