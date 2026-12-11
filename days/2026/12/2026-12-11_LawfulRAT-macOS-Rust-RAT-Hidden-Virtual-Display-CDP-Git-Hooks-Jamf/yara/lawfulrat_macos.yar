/*
  Title: LawfulRAT - Rust macOS RAT / infostealer (Jamf Threat Labs, 2026-12-07)
  Author: Jarmi
  Date: 2026-12-11
  Reference: https://www.jamf.com/blog/lawfulrat-macos-rat/ ; BleepingComputer coverage (2026-12-08)
  Scope: Jamf reports that 785 strings in the agent are encrypted with a custom encstr crate (xorshift64*), so path, domain and
  protocol strings (com.apple.updateservice, relay domains, /rra/v1/tunnel, HVNC Display) are NOT assumed to be present in clear
  text inside the Mach-O. The rules below therefore target:
    1) plaintext on-disk persistence artefacts the agent writes (LaunchAgent plists, the .repair shell script, ~/.githooks hooks,
       the ~/.zshrc line) - text files, high confidence on the published labels and paths;
    2) the code-signing identifiers of the agent and of the klh keylogger helper, which live in the clear-text CodeDirectory of
       the ad-hoc signature (com.apple.tradingview.f2ad7be9, klh-1e78a0eae39e7390) - medium-high confidence, trivially changed
       on rebuild;
    3) plaintext Rust source-path strings (relay_pool.rs, ws_tunnel.rs, vdsp.rs, ...) - LOW confidence, generic file names that
       may collide with unrelated Rust projects; use only for triage of Mach-O files from user-writable locations.
  Sample hashes (for hash-based matching in your EDR, not used below): agent universal 10ac82920e7ade71c8b9d654073a968386ae5117b9c9b85ea783c9c1f6214fb5,
  klh 071b74b0b46000f898d7073d87389c9c076c561c689b4bc8aebd742c16993e43, DMG ba13b482dcce907cabd1650215085addc929b6aaf5de487e5839ce05267ed390.
*/

rule LawfulRAT_Persistence_Text_Artefacts
{
    meta:
        author = "Jarmi"
        description = "LaunchAgent plist, .repair shell script, git hook or shell rc text written by LawfulRAT: labels com.apple.updateservice / com.apple.updateservice.repair pointing into Application Support/com.apple.updateservice, the quoted PLIST_EOF heredoc of the buggy repair script, or hooks / rc lines that launch the core binary. High confidence for the label plus staging-path combination."
        date = "2026-12-11"
        reference = "https://www.jamf.com/blog/lawfulrat-macos-rat/"
        confidence = "high"
        family = "LawfulRAT"
    strings:
        $label_main = "<string>com.apple.updateservice</string>" ascii
        $label_repair = "<string>com.apple.updateservice.repair</string>" ascii
        $stage_dir = "Application Support/com.apple.updateservice/" ascii
        $core = "com.apple.updateservice/core" ascii
        $repair_file = "com.apple.updateservice/.repair" ascii
        $heredoc = "PLIST_EOF" ascii
        $start_iv = "StartInterval" ascii
        $disown = "disown" ascii
        $plist_hdr = "<plist" ascii
    condition:
        filesize < 64KB and
        (
            ($label_main and $stage_dir) or
            ($label_repair and ($start_iv or $repair_file)) or
            ($heredoc and ($label_main or $label_repair or $plist_hdr) and $stage_dir) or
            ($core and $disown) or
            ($core and $plist_hdr)
        )
}

rule LawfulRAT_MachO_CodeSign_Identifiers
{
    meta:
        author = "Jarmi"
        description = "Mach-O (thin or universal) carrying the ad-hoc code-signing identifier of the LawfulRAT agent (com.apple.tradingview.f2ad7be9, SystemInstall.app / core) or of its klh keylogger helper (klh-1e78a0eae39e7390). Identifiers sit in the clear-text CodeDirectory, not in the xorshift64* encrypted string table. Medium-high confidence; a rebuild changes them."
        date = "2026-12-11"
        reference = "https://www.jamf.com/blog/lawfulrat-macos-rat/"
        confidence = "medium"
        family = "LawfulRAT"
    strings:
        $id_agent = "com.apple.tradingview.f2ad7be9" ascii
        $id_klh = "klh-1e78a0eae39e7390" ascii
    condition:
        (uint32(0) == 0xfeedfacf or uint32(0) == 0xcffaedfe or uint32(0) == 0xcafebabe or uint32(0) == 0xbebafeca) and
        filesize < 20MB and
        ($id_agent or $id_klh)
}

rule LawfulRAT_MachO_Rust_Module_Paths_LowConfidence
{
    meta:
        author = "Jarmi"
        description = "LOW confidence triage rule: Mach-O containing several plaintext Rust source-file names reported by Jamf in the LawfulRAT agent (relay_pool.rs, ws_tunnel.rs, framing.rs, fs_ops.rs, session.rs, vdsp.rs, brw.rs, cap.rs). Individually generic; requires the two most distinctive (relay_pool.rs, ws_tunnel.rs) plus at least two others. Use on Mach-O files from user-writable paths only."
        date = "2026-12-11"
        reference = "https://www.jamf.com/blog/lawfulrat-macos-rat/"
        confidence = "low"
        family = "LawfulRAT"
    strings:
        $relay = "relay_pool.rs" ascii
        $ws = "ws_tunnel.rs" ascii
        $framing = "framing.rs" ascii
        $fsops = "fs_ops.rs" ascii
        $session = "session.rs" ascii
        $vdsp = "vdsp.rs" ascii
        $brw = "brw.rs" ascii
        $cap = "cap.rs" ascii
    condition:
        (uint32(0) == 0xfeedfacf or uint32(0) == 0xcffaedfe or uint32(0) == 0xcafebabe or uint32(0) == 0xbebafeca) and
        filesize < 20MB and
        $relay and $ws and
        (
            ($framing and ($fsops or $session or $vdsp or $brw or $cap)) or
            ($fsops and ($session or $vdsp or $brw or $cap)) or
            ($session and ($vdsp or $brw or $cap)) or
            ($vdsp and ($brw or $cap)) or
            ($brw and $cap)
        )
}
