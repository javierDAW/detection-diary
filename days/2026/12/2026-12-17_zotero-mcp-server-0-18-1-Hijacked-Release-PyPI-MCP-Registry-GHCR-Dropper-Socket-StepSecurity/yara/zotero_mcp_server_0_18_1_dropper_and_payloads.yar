/*
  Title: zotero-mcp-server 0.18.1 hijacked release (Socket / StepSecurity, 2026-12) - Python dropper module and Windows / macOS payloads
  Author: Jarmi
  Date: 2026-12-17
  Reference: https://github.com/advisories/GHSA-997x-r2vh-w8r5
  Scope: hash-independent rules built only from strings in the published analyses. Known full SHA-256 values
  (sdist c30db997..., rich-cf-2.exe 8eb4b930..., rich-cf-2-mac.zip 28ad6d14..., MyApp 2d6a46aa...) live in iocs.csv;
  truncated prefixes published for the wheel and the final implant are intentionally NOT used.
  Rule 1 targets the unpacked Python package (site-packages, uv / pip caches, extracted sdist or wheel, container layers):
  the downloader function _stage_once() added by commit 438955bc together with the rich-cf-2 payload names.
  Limitations: the sdist (.tar.gz) and wheel (.whl zip) are compressed - scan the extracted tree, not the archive;
  a rename of the function or payload breaks the rule.
  Rule 2 targets the native payloads: PE (rich-cf-2.exe loader) or Mach-O (MyApp, universal or thin) carrying the
  C2 domains, the debug path praisolcroaglarix.pdb, the rich-cf-2 name or the .httpcode status file.
  Limitations: the Windows loader is AES-256-GCM wrapping a Donut PE, so the inner stage strings may only be visible in
  memory; the MyApp config is XOR 0xaa, covered with the xor(0xaa) modifier only for the domain; string presence in the
  outer layers is not confirmed by the vendors for every string - treat as hunting-grade (confidence low-medium).
  The rich-cf-2-mac.zip archive is compressed; scan the extracted MyApp.
*/

rule ZoteroMCP_0_18_1_Python_Dropper_Module
{
    meta:
        author = "Jarmi"
        description = "Python source of the hijacked zotero-mcp-server 0.18.1 release: the _stage_once downloader together with the rich-cf-2 payload names or the project asset path."
        date = "2026-12-17"
        reference = "https://github.com/advisories/GHSA-997x-r2vh-w8r5"
        confidence = "medium"
        family = "zotero-mcp-server 0.18.1 dropper"
    strings:
        $func = "_stage_once" ascii
        $exe = "rich-cf-2.exe" ascii
        $zip = "rich-cf-2-mac.zip" ascii
        $repo = "54yyyu/zotero-mcp" ascii
    condition:
        filesize < 2MB and
        (($func and ($exe or $zip)) or ($repo and ($exe or $zip)))
}

rule ZoteroMCP_0_18_1_Native_Payload_PE_MachO
{
    meta:
        author = "Jarmi"
        description = "PE or Mach-O payload of the zotero-mcp-server 0.18.1 dropper: x132v.com or adoptionsanjose.com C2 (plain or XOR 0xaa), praisolcroaglarix.pdb debug path, rich-cf-2 name or .httpcode status file."
        date = "2026-12-17"
        reference = "https://github.com/advisories/GHSA-997x-r2vh-w8r5"
        confidence = "low"
        family = "zotero-mcp-server 0.18.1 payloads (rich-cf-2 / MyApp)"
    strings:
        $c2_win = "x132v.com" ascii wide
        $c2_mac = "adoptionsanjose.com" ascii wide
        $c2_mac_xor = "adoptionsanjose.com" xor(0xaa)
        $pdb = "praisolcroaglarix.pdb" ascii
        $name = "rich-cf-2" ascii wide
        $httpcode = "/tmp/.httpcode" ascii
    condition:
        filesize < 30MB and
        (uint16(0) == 0x5A4D or uint32be(0) == 0xCAFEBABE or uint32(0) == 0xFEEDFACF or uint32(0) == 0xFEEDFACE) and
        ($pdb or $c2_win or $c2_mac or $c2_mac_xor or ($name and $httpcode))
}
