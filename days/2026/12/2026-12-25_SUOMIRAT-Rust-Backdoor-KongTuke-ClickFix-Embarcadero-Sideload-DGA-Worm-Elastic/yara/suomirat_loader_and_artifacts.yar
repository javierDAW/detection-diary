/*
  Title: SUOMIRAT - module strings, published hashes and scripts changed by the worm (hunting rules)
  Author: Jarmi
  Date: 2026-12-25
  Reference: https://elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke (Elastic Security Labs, 2026-12-18)
  Scope:
  Built ONLY from strings and hashes published in the reporting. NO sample was reviewed. Elastic ships its own rule,
  Windows.Trojan.SuomiRAT; prefer it when you can get it. Silence does not clear a file.
  Rule 1: PE with SUOMIRAT strings. Medium confidence. The agent in vclx370.dat is encrypted on disk, so the strings may be visible
          only in the unpacked module. The MZ check also fails on a mapped region without a PE header.
  Rule 2: published SHA-256 values. Medium confidence as set here, because the files were not reviewed; exact match only.
  Rule 3: script with the marker pair that the worm uses around its injected block. Medium confidence. The exact line syntax around
          the markers is not known here. It can also hit notes and reports about the case.
*/

import "hash"

rule SUOMIRAT_PE_Strings
{
    meta:
        author = "Jarmi"
        description = "PE file with SUOMIRAT environment variable, mutex, build path, marker or C2 route strings (public reporting, no sample reviewed)"
        date = "2026-12-25"
        reference = "https://elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke"
        confidence = "medium"
        family = "SUOMIRAT"
    strings:
        $env_agent = "SUOMI_AGENT" ascii wide
        $env_browser = "SUOMI_BROWSER" ascii wide
        $env_worker = "SUOMI_WORKER" ascii wide
        $env_h = "SUOMI_H" ascii wide fullword
        $env_k = "SUOMI_K" ascii wide fullword
        $mutex = "suomi_com_guard_" ascii wide
        $build = "suomimania" ascii wide
        $marker = "somedaysomeyear" ascii wide nocase
        $route = "/agent/v2/handshake" ascii wide
        $module_a = "vclx370" ascii wide
        $module_b = "vclimg370" ascii wide
        $startup = "ThemeCache.cmd" ascii wide
    condition:
        // vclx370 and vclimg370 follow a real Embarcadero naming style, so they never match alone.
        filesize < 30MB and
        uint16(0) == 0x5A4D and
        (
            ($env_agent or $env_browser or $env_worker or $mutex or $build or $marker) or
            ($env_h and $env_k) or
            ($route and ($module_a or $module_b or $startup)) or
            ($startup and ($module_a or $module_b))
        )
}

rule SUOMIRAT_Published_Hashes
{
    meta:
        author = "Jarmi"
        description = "Exact SHA-256 match for four published vclimg370.bpl modules and one KongTuke JavaScript loader"
        date = "2026-12-25"
        reference = "https://elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke"
        confidence = "medium"
        family = "SUOMIRAT"
    condition:
        filesize < 30MB and
        (
            hash.sha256(0, filesize) == "2e6d1fbb7b63f4f284931d61a4fe8d7ca796812d14350289e5cab82e9862b48f" or
            hash.sha256(0, filesize) == "8232e7c54717dd64532a0942a2e16d59c9713ba73ad4028922b039527515d0b1" or
            hash.sha256(0, filesize) == "182464195b349309998c3eb07ae16e5fcaa12867f16089c6d946880c9a3ea87c" or
            hash.sha256(0, filesize) == "ed3c5de5a9a9a3082b3e66d3138e866d26435b3a9eb518ebc05d4242ea77cfa0" or
            hash.sha256(0, filesize) == "8b2658a47e119be434d91ef43784de82426265541f871adf2d28f03a1f3418ce"
        )
}

rule SUOMIRAT_Worm_Injected_Script_Markers
{
    meta:
        author = "Jarmi"
        description = "Script file with the start marker vclimg370 and the end marker vclimg370-end of a block injected by the SUOMIRAT worm"
        date = "2026-12-25"
        reference = "https://elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke"
        confidence = "medium"
        family = "SUOMIRAT"
    strings:
        // The start marker is a prefix of the end marker, so the regex excludes "-end" and file names such as vclimg370.bpl.
        $start = /vclimg370[^\-\.A-Za-z0-9]/ ascii wide
        $end = "vclimg370-end" ascii wide
    condition:
        // The worm targets scripts under about 1 MB; the margin allows for the injected block.
        filesize < 2MB and
        uint16(0) != 0x5A4D and
        $start and $end
}
