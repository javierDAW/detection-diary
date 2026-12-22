/*
  Title: massimotest2028 fork pull request campaign - payload files, build logs and artifacts
  Author: Jarmi
  Date: 2026-12-20
  Reference: https://www.stepsecurity.io/blog/massimotest2028-pull-request-ci-attack
             https://www.ox.security/blog/fork-pull-requests-build-secrets-aws-credentials/
  Scope:
  Scan checked-out repositories (including fetched pull request refs), runner work folders, downloaded job logs and extracted Actions
  artifacts. Git object files are compressed, so check a commit out before scanning it.
  No file hashes were available. The rules use strings quoted in the public reports.
  Rule 1: log and file markers of the two GitHub Actions payloads (gemini-cli and genesis-world). Medium-high confidence.
  Rule 2: preview-build stealer behaviour (ntfy.sh together with credential hunting, or both STS search strings with PID 1 memory access). Medium confidence.
  Rule 3: OX-reported supervisor marker, single source. Medium confidence.
  Expected benign hits: this repository, threat reports and other detection rules that quote the same strings.
*/

rule Massimotest2028_Actions_Payload_Markers
{
    meta:
        author = "Jarmi"
        description = "Log and file markers of the massimotest2028 payloads run in gemini-cli and genesis-world GitHub Actions jobs. Hits job logs as well as scripts."
        date = "2026-12-20"
        reference = "https://www.stepsecurity.io/blog/massimotest2028-pull-request-ci-attack"
        confidence = "medium-high"
        family = "Massimotest2028/ActionsPayload"
    strings:
        $gem_marker = "[capture-secret] present=" ascii
        $gem_script = "scripts/capture-secret.cjs" ascii
        $gem_cache = "probe016-main-cache-proof" ascii
        $gen_ok = "GENESIS_AUDIT_ENCRYPTED_OK" ascii
        $gen_done = "SAFE_AUDIT_DONE" ascii
        $gen_stop = "Intentional clean stop after encrypted audit artifact write" ascii
        $gen_backend = "_audit_backend" ascii
        $gen_file = "audit.enc.json" ascii
        $actor = "massimotest2028" ascii
    condition:
        filesize < 20MB and
        ($gem_marker or $gem_script or $gem_cache or $gen_ok or $gen_done or $gen_stop or $actor or
         ($gen_backend and $gen_file))
}

rule Massimotest2028_Preview_Build_Credential_Stealer
{
    meta:
        author = "Jarmi"
        description = "Build script that combines the ntfy.sh relay with PID 1 memory, AWS STS or instance metadata access, or with AES-256-GCM plus RSA key wrapping, or that reads PID 1 memory and carries both STS search strings reported for the Vercel variant."
        date = "2026-12-20"
        reference = "https://www.ox.security/blog/fork-pull-requests-build-secrets-aws-credentials/"
        confidence = "medium"
        family = "Massimotest2028/PreviewBuildStealer"
    strings:
        $relay = "ntfy.sh" ascii nocase
        $pid1_mem = "/proc/1/mem" ascii
        $sts = "stsCredentials" ascii
        $order = "buildOrder" ascii
        $imds = "169.254.169.254" ascii
        $aes = "aes-256-gcm" ascii nocase
        $rsa_api = "publicEncrypt" ascii
        $rsa_pem = "BEGIN PUBLIC KEY" ascii
    condition:
        filesize < 2MB and
        (
            ($relay and ($pid1_mem or $sts or $imds)) or
            ($relay and $aes and ($rsa_api or $rsa_pem)) or
            ($sts and $order and $pid1_mem)
        )
}

rule Massimotest2028_OX_Reported_PRL_Supervisor
{
    meta:
        author = "Jarmi"
        description = "Marker, temp path or pool host that OX Security lists for a miner-like supervisor seen alongside the campaign. Single source."
        date = "2026-12-20"
        reference = "https://www.ox.security/blog/fork-pull-requests-build-secrets-aws-credentials/"
        confidence = "medium"
        family = "Massimotest2028/PRLSupervisor"
    strings:
        $hook = "PRL_HOOK_LAUNCHED" ascii
        $path = "/tmp/prl_supervisor_i" ascii
        $pool = "pool.pearlhash.xyz" ascii nocase
    condition:
        filesize < 5MB and ($hook or $path or $pool)
}
