/*
  Title: ARTEX - user agent strings in logs, pcap extracts and memory dumps (hunting rule)
  Author: Jarmi
  Date: 2026-12-29
  Reference: Unit 42 timely threat intel (2026-12-15) and FBI PSA I-120526 (2026-12-05)
  Scope:
  Built ONLY from published user agent strings. NO sample was reviewed and no hash is public for this case. This is a triage aid for
  collected evidence, not a malware signature, and NOT a detection of the Orlando Health intrusion, which has no public indicators.
  A hit in a web log means that a request with the string arrived; it does not prove a compromise.
  python-requests/2.34.2 is left out because it is a generic library string. The "spa-api-recon spider" agent is covered by $spa.
  Limits: compressed logs must be unpacked first, and TLS traffic must be decrypted first. The size limit also means that the rule does
  not match on a live process: dump the memory to a file, and split images over 2 GB.
  Expect hits on threat reports, detection content and this repository.
*/

rule ARTEX_User_Agent_Strings_Hunt
{
    meta:
        author = "Jarmi"
        description = "File with an ARTEX user agent string from Unit 42 or FBI reporting; hunting aid for logs, pcap extracts and memory dumps"
        date = "2026-12-29"
        reference = "https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-15-ARTEX-use-in-CL-CRI-1331-activity.txt"
        reference2 = "https://www.ic3.gov/PSA/2026/PSA261205"
        confidence = "low"
        family = "ARTEX"
    strings:
        $recon = "artex-recon" ascii wide nocase
        $spa = "spa-api-recon" ascii wide nocase
        $auth = "artex-auth-pentest" ascii wide nocase
    condition:
        filesize < 2048MB and
        ($recon or $spa or $auth)
}
