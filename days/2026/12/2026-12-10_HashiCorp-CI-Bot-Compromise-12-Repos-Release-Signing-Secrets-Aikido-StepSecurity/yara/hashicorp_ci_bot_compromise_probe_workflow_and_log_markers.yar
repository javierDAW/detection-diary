/*
  Title: HashiCorp CI-bot compromise (2026-12-05) - probe workflows, probe Go tests and job-log markers
  Author: Jarmi
  Date: 2026-12-10
  Reference: StepSecurity timeline blog (2026-12-08/09) https://www.stepsecurity.io/blog/hashicorp-ci-bot-compromise-timeline ; Aikido Security (2026-12-07) https://aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk ;
             HashiCorp HCSEC-2026-64 https://discuss.hashicorp.com/c/security
  Scope: No file hashes are published for this campaign. These rules match only strings published by StepSecurity / HCSEC-2026-64:
  the exfil IP, the lhr.life tunnel hosts, the Vault OIDC audience and login path, the private reusable workflow reference, the
  probe log markers and the out/sec.json artifact name. Intended for TEXT artefacts: repository checkouts (.github/, *_test.go,
  next.config.ts, scripts/), downloaded GitHub Actions job logs and SIEM exports. Not for binaries. The generic workflow heuristic
  (toJSON(secrets) plus an outbound sink) is low confidence: some legitimate workflows serialise secrets for matrix jobs.
*/

rule HashiCorp_CI_Bot_Compromise_Probe_Workflow_Or_GoTest
{
    meta:
        author = "Jarmi"
        description = "Workflow YAML, composite action, Go test or JS/TS config containing infrastructure or payload strings from the 2026-12-05 HashiCorp machine-user compromise: 32.197.127.15, the two lhr.life tunnel hosts, euploading.com, the ci-vault.hashicorp.services OIDC audience with auth/github-jwt/login, the zz-reuse-6726 reusable workflow, or the PROBE6404B: marker of zz_probe_6404_test.go. High confidence for the literal IOCs."
        date = "2026-12-10"
        reference = "https://www.stepsecurity.io/blog/hashicorp-ci-bot-compromise-timeline"
        confidence = "high"
        family = "HashiCorp CI-bot compromise probe payloads"
    strings:
        $ip = "32.197.127.15" ascii wide
        $lhr1 = "196135808be492.app.lhr.life" ascii wide nocase
        $lhr2 = "7feffc3d6d4b50.app.lhr.life" ascii wide nocase
        $eup = "euploading.com" ascii wide nocase
        $aud = "ci-vault.hashicorp.services" ascii wide
        $jwt = "auth/github-jwt/login" ascii wide
        $reuse = "zz-reuse-6726.yml" ascii wide
        $reuse_ref = "probe-6726-ru-22305" ascii wide
        $m6404 = "PROBE6404B:" ascii wide
        $secjson = "out/sec.json" ascii wide
        $tojson = "toJSON(secrets)" ascii wide nocase
    condition:
        filesize < 2MB and
        ($ip or $lhr1 or $lhr2 or $eup or $reuse or $reuse_ref or $m6404 or ($aud and $jwt) or ($secjson and $tojson))
}

rule HashiCorp_CI_Bot_Compromise_Job_Log_Markers
{
    meta:
        author = "Jarmi"
        description = "GitHub Actions job log (or SIEM export of one) containing the probe output markers published by StepSecurity for the 2026-12-05 HashiCorp machine-user compromise: PROBE6404B:, PROBE_TOTAL:, H0:TESTACC_, === END PROBE ===, or B64:<n>: chunks together with PROBEOK / PROBEERR. Encoded secrets printed to public logs bypass GitHub masking; a hit means the log itself is a secret leak and must be deleted and the secrets rotated."
        date = "2026-12-10"
        reference = "https://www.stepsecurity.io/blog/hashicorp-ci-bot-compromise-timeline"
        confidence = "medium"
        family = "HashiCorp CI-bot compromise probe payloads"
    strings:
        $m_6404 = "PROBE6404B:" ascii wide
        $m_total = "PROBE_TOTAL:" ascii wide
        $m_testacc = "H0:TESTACC_" ascii wide
        $m_end = "=== END PROBE ===" ascii wide
        $m_ok = "PROBEOK" ascii wide
        $m_err = "PROBEERR" ascii wide
        $m_b64 = /B64:[0-9]{1,6}:/ ascii
    condition:
        filesize < 50MB and
        ($m_6404 or $m_total or $m_testacc or $m_end or ($m_b64 and ($m_ok or $m_err)))
}

rule HashiCorp_CI_Bot_Compromise_Generic_Secret_Dump_Workflow
{
    meta:
        author = "Jarmi"
        description = "Generic, low confidence: GitHub Actions workflow or composite action that serialises all secrets or the environment and sends or re-encodes them, matching the shapes StepSecurity describes (toJSON(secrets) POSTed with github.token; env piped to curl to webhook.site; secrets printed as hex with xxd -p; ACTIONS_ID_TOKEN_REQUEST_URL used to mint OIDC tokens). Use on repository checkouts to find workflows that need review."
        date = "2026-12-10"
        reference = "https://www.stepsecurity.io/blog/hashicorp-ci-bot-compromise-timeline"
        confidence = "low"
        family = "CI secret exfiltration workflow (generic)"
    strings:
        $y_on = "on:" ascii
        $y_steps = "steps:" ascii
        $s_tojson = "toJSON(secrets)" ascii nocase
        $s_inherit = "secrets: inherit" ascii
        $s_oidc = "ACTIONS_ID_TOKEN_REQUEST_URL" ascii
        $x_envcurl = /env\s*\|\s*curl/ ascii
        $x_xxd = "xxd -p" ascii
        $x_webhook = "webhook.site" ascii nocase
        $x_lhr = ".lhr.life" ascii nocase
        $x_curl_post = /curl[^\n]{0,80}(-d|--data|-X\s*POST|--data-binary)/ ascii
    condition:
        filesize < 200KB and
        ($y_on and $y_steps) and
        (($s_tojson or $s_inherit or $s_oidc) and ($x_envcurl or $x_xxd or $x_webhook or $x_lhr or $x_curl_post))
}
