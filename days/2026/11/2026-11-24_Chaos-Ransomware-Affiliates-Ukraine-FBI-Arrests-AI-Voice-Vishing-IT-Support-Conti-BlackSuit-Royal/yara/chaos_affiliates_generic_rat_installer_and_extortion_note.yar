/*
  Title: Chaos ransomware affiliates (Ukraine / FBI arrests, 2026-11-18) - GENERIC hunting rules
  Author: Jarmi
  Date: 2026-11-24
  Reference: https://www.bleepingcomputer.com/news/security/ukraine-fbi-arrest-ransomware-gang-members-tied-to-40m-in-ransoms/
  Reference: https://computerweekly.com/news/366654831/Ukrainian-police-arrest-former-members-of-Conti-ransomware-group
  Scope: No sample, hash, ransom note name or file extension was published for this group. These rules contain NO family-specific strings.
  Rule 1 inventories TeamViewer / AnyDesk binaries by vendor strings (court records name both tools, alleged) so they can be swept from user
  profile folders where an IT-support vishing caller would have them dropped. Rule 2 matches generic double-extortion note wording
  (encryption + data theft + publication threat), the outcome described in press for this group. Confidence low; use for triage sweeps, not blocking.
*/

rule Generic_RemoteAccessTool_TeamViewer_AnyDesk_Binary
{
    meta:
        author = "Jarmi"
        description = "GENERIC: PE file carrying TeamViewer or AnyDesk vendor/product strings - inventory of remote access tools for sweeps of Downloads, Desktop and Temp (vishing-assisted installs). Not a malware signature."
        date = "2026-11-24"
        reference = "https://www.bleepingcomputer.com/news/security/ukraine-fbi-arrest-ransomware-gang-members-tied-to-40m-in-ransoms/"
        confidence = "low"
        family = "generic-remote-access-tool"
    strings:
        $tv_vendor = "TeamViewer Germany GmbH" ascii wide
        $tv_prod = "TeamViewer" wide
        $ad_vendor = "AnyDesk Software GmbH" ascii wide
        $ad_prod = "AnyDesk" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 120MB and
        (
            ($tv_vendor and $tv_prod) or
            ($ad_vendor and $ad_prod)
        )
}

rule Generic_DoubleExtortion_Ransom_Note_Text
{
    meta:
        author = "Jarmi"
        description = "GENERIC: small text/HTML file with double-extortion wording (files encrypted + data downloaded + publication threat + payment/contact). Derived from the described behavior, not from a Chaos note."
        date = "2026-11-24"
        reference = "https://www.bleepingcomputer.com/news/security/ukraine-fbi-arrest-ransomware-gang-members-tied-to-40m-in-ransoms/"
        confidence = "low"
        family = "generic-double-extortion-note"
    strings:
        $enc1 = "files have been encrypted" ascii wide nocase
        $enc2 = "files are encrypted" ascii wide nocase
        $exf1 = "downloaded your data" ascii wide nocase
        $exf2 = "data has been stolen" ascii wide nocase
        $exf3 = "exfiltrated" ascii wide nocase
        $pub1 = "will be published" ascii wide nocase
        $pub2 = "publish your data" ascii wide nocase
        $pub3 = "leak site" ascii wide nocase
        $pay1 = "bitcoin" ascii wide nocase
        $pay2 = ".onion" ascii wide nocase
        $pay3 = "decryptor" ascii wide nocase
    condition:
        filesize < 64KB and uint16(0) != 0x5A4D and
        ($enc1 or $enc2) and
        ($exf1 or $exf2 or $exf3) and
        ($pub1 or $pub2 or $pub3) and
        ($pay1 or $pay2 or $pay3)
}
