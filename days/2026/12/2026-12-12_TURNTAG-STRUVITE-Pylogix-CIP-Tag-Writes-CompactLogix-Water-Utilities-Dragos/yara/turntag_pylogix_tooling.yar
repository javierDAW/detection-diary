/*
  Title: TURNTAG / STRUVITE - pylogix-based tag-write tooling and captures
  Author: Jarmi
  Date: 2026-12-12
  Reference: https://www.dragos.com/blog/turntag-ics-malware-struvite (Dragos, 2026-12-09)
             https://industrialcyber.co/industrial-cyber-attacks/dragos-links-struvite-hackers-to-turntag-malware-campaign-manipulating-exposed-industrial-controllers/
             https://pypi.org/project/pylogix/ (library source checked: release 1.1.8)
  Scope: NO TURNTAG SAMPLE IS PUBLIC. Dragos says TURNTAG is a small set of Python scripts built on pylogix that record tag values,
  write operator-supplied values and read them back. These rules therefore target (1) the pylogix library itself through constants
  verified in its source, (2) short Python scripts that import pylogix and write tags with alarm or bypass vocabulary, and (3) packet
  captures that contain the pylogix default Forward Open identity. Rules 1 and 3 match ANY pylogix user, including legitimate tools.
*/

rule Pylogix_Library_Default_Identity_Constants
{
    meta:
        author = "Jarmi"
        description = "pylogix source file carrying its default CIP identity (originator vendor 0x1337, originator serial 42) and context table; marks a host able to read and write Logix tags from Python"
        date = "2026-12-12"
        reference = "https://pypi.org/project/pylogix/"
        confidence = "medium"
        family = "pylogix (library used by TURNTAG)"
    strings:
        $vendor = "_vendor_id = 0x1337" ascii
        $serial = "_originator_serial = 42" ascii
        $ctx_table = "0: 0x6572276557," ascii
        $fo_large = "cip_service = 0x5B" ascii
        $fo_std = "cip_service = 0x54" ascii
    condition:
        filesize < 200KB and
        ($vendor and $serial) and
        ($ctx_table or $fo_large or $fo_std)
}

rule TURNTAG_Like_Pylogix_Bulk_Tag_Write_Script
{
    meta:
        author = "Jarmi"
        description = "Short Python script importing pylogix that calls Write() and names alarm, bypass, shutdown or limit tags; matches TURNTAG behaviour as described by Dragos. No sample available, heuristic."
        date = "2026-12-12"
        reference = "https://www.dragos.com/blog/turntag-ics-malware-struvite"
        confidence = "low"
        family = "TURNTAG (heuristic)"
    strings:
        $imp1 = "from pylogix import PLC" ascii
        $imp2 = "import pylogix" ascii
        $write = ".Write(" ascii
        $read = ".Read(" ascii
        $kw1 = "alarm" ascii nocase
        $kw2 = "bypass" ascii nocase
        $kw3 = "shutdown" ascii nocase
        $kw4 = "setpoint" ascii nocase
        $kw5 = "timer" ascii nocase
        $cfg1 = "json.load" ascii
        $cfg2 = "csv.reader" ascii
        $cfg3 = "csv.DictReader" ascii
    condition:
        filesize < 300KB and
        ($imp1 or $imp2) and $write and $read and
        ($kw1 or $kw2 or $kw3 or $kw4 or $kw5) and
        ($cfg1 or $cfg2 or $cfg3)
}

rule Pylogix_ForwardOpen_Identity_In_Capture
{
    meta:
        author = "Jarmi"
        description = "Packet capture containing the pylogix default Forward Open identity (vendor 0x1337, serial 42, multiplier 3) and its fixed O->T connection id; run on pcaps from OT span ports, not on endpoints"
        date = "2026-12-12"
        reference = "https://pypi.org/project/pylogix/"
        confidence = "medium"
        family = "pylogix (library used by TURNTAG)"
    strings:
        $fo_ident = { 37 13 2A 00 00 00 03 }
        $fo_head_std = { 54 02 20 06 24 01 0A 0E 02 00 00 20 }
        $fo_head_large = { 5B 02 20 06 24 01 0A 0E 02 00 00 20 }
        $listid_ctx = { 63 00 00 00 [8] FA 00 48 69 4D 6F 6D 00 }
    condition:
        (uint32(0) == 0xa1b2c3d4 or uint32(0) == 0xd4c3b2a1 or uint32(0) == 0x0a0d0d0a) and
        (($fo_ident and ($fo_head_std or $fo_head_large)) or $listid_ctx)
}
