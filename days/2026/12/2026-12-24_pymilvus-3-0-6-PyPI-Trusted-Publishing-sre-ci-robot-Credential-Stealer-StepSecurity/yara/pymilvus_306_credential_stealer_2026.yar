/*
  Title: PyMilvus 3.0.6 / 3.1.0rc122 credential stealer - Python source strings and published file hashes
  Author: Jarmi
  Date: 2026-12-24
  Reference: StepSecurity, "pymilvus Compromised on PyPI" (2026-12-22)
  Scope:
  Rules 1 and 2 read plain Python source. Wheels and sdists are compressed, so unpack them first or scan site-packages, container
  layers and mirror caches after extraction. No sample was available here: rules use strings published by StepSecurity and were not
  tested on the real file. Rule 3 is an exact match on published SHA-256 values and works on the archives themselves.
*/

import "hash"

rule PyMilvus_306_Stealer_Marker_Or_Collector
{
    meta:
        author = "Jarmi"
        description = "Python source with the pymilvus 3.0.6 injection marker, or its collector address together with the upload path or collector function names."
        date = "2026-12-24"
        reference = "https://stepsecurity.io/blog/pymilvus-compromised-pypi-3-0-6-credential-stealer"
        confidence = "high"
        family = "pymilvus-stealer"
    strings:
        $marker = "Supply chain injection: pymilvus package" ascii
        $ip = "131.162.125.176" ascii
        $path = "/collect" ascii
        $fn_proc = "_collect_proc1" ascii
        $fn_files = "_collect_files" ascii
    condition:
        filesize < 1MB and
        (
            $marker or
            ($ip and ($path or $fn_proc or $fn_files))
        )
}

rule Python_Import_Time_Developer_Credential_Collector_Low
{
    meta:
        author = "Jarmi"
        description = "Low confidence. Python source that starts a daemon thread and names several credential stores collected by the pymilvus 3.0.6 stealer. Triage by hand, do not block."
        date = "2026-12-24"
        reference = "https://stepsecurity.io/blog/pymilvus-compromised-pypi-3-0-6-credential-stealer"
        confidence = "low"
        family = "generic-python-stealer"
    strings:
        $import = "import " ascii
        $daemon = /daemon\s{0,4}=\s{0,4}True/ ascii
        $net_a = "urllib" ascii
        $net_b = "requests" ascii
        $net_c = "http.client" ascii
        $environ1 = "proc/1/environ" ascii
        $vault = ".vault-token" ascii
        $awsvault = ".aws-vault" ascii
        $gitcred = ".git-credentials" ascii
        $claude = ".claude" ascii
        $codex = ".codex" ascii
    condition:
        filesize < 1MB and
        $import and $daemon and
        ($net_a or $net_b or $net_c) and
        ($vault or $awsvault) and
        $gitcred and
        ($environ1 or $claude or $codex)
}

rule PyMilvus_306_Published_File_Hashes
{
    meta:
        author = "Jarmi"
        description = "Exact SHA-256 match on the malicious pymilvus/__init__.py, the 3.0.6 wheel or the 3.0.6 sdist."
        date = "2026-12-24"
        reference = "https://stepsecurity.io/blog/pymilvus-compromised-pypi-3-0-6-credential-stealer"
        confidence = "high"
        family = "pymilvus-stealer"
    condition:
        filesize < 50MB and
        (
            hash.sha256(0, filesize) == "4a15afd2e627763b22d9ccba980d8a48a32ed7169dad4df7148dab0f1e5b8bef" or
            hash.sha256(0, filesize) == "cb09b05151f251c0daa552122b8e9a61922ff305102dc9ffdd46d9973daaed8d" or
            hash.sha256(0, filesize) == "c85afda291f2f942f4d6972b7085cfd04837abcb6c377c01f8c2f8b5096d98ab"
        )
}
