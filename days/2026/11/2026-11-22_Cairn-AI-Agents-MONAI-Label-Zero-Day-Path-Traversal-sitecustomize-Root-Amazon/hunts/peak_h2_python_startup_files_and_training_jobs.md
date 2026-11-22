# PEAK hunt H2 - planted Python startup files and unexpected training jobs on MONAI Label hosts

## Prepare

**Hypothesis.** If an attacker reached arbitrary file write on a MONAI Label server (GHSA-qc22-rmgc-vg94), then a `sitecustomize.py`, `usercustomize.py` or `.pth` file that no package manager installed sits in a Python environment used by the server, and an unusual training job (or other API call that spawns a new Python process) followed it, executing the payload under the service account. In the Cairn case (Amazon Threat Intelligence, 2026-11-20) the payload was a Python reverse shell in `sitecustomize.py` and the process connected back as root.

**ATT&CK.** T1546.018 (Python Startup Hooks), T1059.006 (Python), T1059.004 (Unix Shell), T1190 (Exploit Public-Facing Application).

**Data sources.** File system of every Python environment on the host, package manifests (`*.dist-info/RECORD`, dpkg/rpm databases), endpoint file and process events (`kql/k1`, `kql/k2`, `sigma/01`, `sigma/02`), MONAI Label server logs (training job requests, upload requests), shell history, outbound connection logs.

**Scope window.** From first exposure of the server (or 2026-09-01 at the latest) to now.

## Execute

1. Enumerate startup files across all interpreters without importing them (do not start Python inside a suspect environment; use a trusted interpreter or plain shell tools):

```bash
# Author: Jarmi
find / \( -name 'sitecustomize.py' -o -name 'usercustomize.py' -o -name '*.pth' \) -not -path '/proc/*' 2>/dev/null \
  -exec stat -c '%y %U %s %n' {} \; | sort
```

2. Compare each hit against package manifests. A startup file not listed in any `RECORD` file or OS package database is unowned:

```bash
# Author: Jarmi
for f in $(find / \( -name 'sitecustomize.py' -o -name 'usercustomize.py' -o -name '*.pth' \) -not -path '/proc/*' 2>/dev/null); do
  b=$(basename "$f")
  if ! grep -rqs -- "$b" $(dirname "$f")/*.dist-info/RECORD && ! dpkg -S "$f" >/dev/null 2>&1 && ! rpm -qf "$f" >/dev/null 2>&1; then
    echo "UNOWNED: $f"; sha256sum "$f"
  fi
done
```

3. Read unowned files as text (`cat -v`) and scan them with `yara/cairn_monai_python_startup_payloads.yar`. Look for socket connect plus shell spawn, or exec of decoded content.
4. Check whether the file owner matches the MONAI Label service account and whether the modification time lines up with upload requests in the server log.
5. Review training job history and server logs for jobs nobody on the team started, especially shortly after an unowned startup file appeared; correlate with `kql/k2` (python processes spawned from the server lineage that launch shells or open sockets) and with outbound connections from the server.

## Expected results

- Clean: startup files present only when owned by a package (for example distribution-provided `sitecustomize.py`, `distutils-precedence.pth`, editable-install `.pth` files).
- Compromised: an unowned `sitecustomize.py` (or `.pth`) written by the server account, followed by a training request and an outbound connection from a new Python process.

## False positives

- Editable installs (`pip install -e`) and environment tools create `.pth` files; they are usually listed in a `RECORD` file or reference a local project path.
- Hand-written `sitecustomize.py` used by an admin for environment tuning; confirm with the owner.

## Action on match

- Preserve the file, hash it and capture memory and process state before removal; isolate the host.
- Assume code ran as the service account (root if so configured): rebuild the host from a known-good image rather than cleaning in place, rotate every credential and token on it, and review lateral movement to other research hosts.
- Block the outbound destination observed in the reverse-shell connection and add it to local IOCs.

## Knowledge

Python startup files turn a file-write bug into code execution with no further vulnerability: the attacker only needs something that starts a new interpreter. Any API that launches a worker process (training, inference, batch infer) is such a trigger, so the write and the execution can be hours apart.
