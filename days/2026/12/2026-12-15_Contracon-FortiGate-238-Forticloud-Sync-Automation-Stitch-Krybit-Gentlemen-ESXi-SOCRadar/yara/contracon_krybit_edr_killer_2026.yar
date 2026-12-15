/*
  Title: Contracon ransomware affiliate (SOCRadar, 2026-12-10) - ransom note and CONTRACON marker, published binary hashes
         (Contracon Windows and ESXi lockers, Krybit clients, EDR killer), staging-toolkit script names, Krybit client protocol strings
  Author: Jarmi
  Date: 2026-12-15
  Reference: https://socradar.io/blog/contracon-ransomware-the-gentlemen-krybit/
  Scope:
  Rule 1 matches the ransom note README-CONTRACON.txt (also written to /etc/motd on ESXi) by its published contacts (contraconsu@proton.me,
  Tox ID) plus the brand, and any file carrying the "--marker--CONTRACON" marker from the vendor IOC table. High confidence for contacts,
  medium for the marker (its offset inside encrypted files is not published, so it is searched anywhere). Note wording is not published.
  Rule 2 matches the six published SHA-256 values. High confidence.
  Rule 3 matches text (logs, shell history, http_server.log-style directory listings, cmd.txt, archives in clear) naming at least two
  scripts of the exposed staging toolkit. LOW confidence: only the file NAMES are published, not their contents.
  Rule 4 matches a Krybit exfil client by its published endpoints, HTTP header names, flag and YBRK container magic. LOW-medium confidence:
  strings may be obfuscated or stack-built in other builds; the YBRK offset in upload containers is not published.
*/

import "hash"

rule Contracon_Ransom_Note_Contacts_Or_Marker
{
    meta:
        author = "Jarmi"
        description = "Contracon ransom note (README-CONTRACON.txt or /etc/motd copy) with the published proton.me mailbox or Tox ID, or any file carrying the --marker--CONTRACON marker."
        date = "2026-12-15"
        reference = "https://socradar.io/blog/contracon-ransomware-the-gentlemen-krybit/"
        confidence = "high"
        family = "Contracon"
    strings:
        $mail = "contraconsu@proton.me" ascii wide nocase
        $tox = "F7DE5EA69ED598A229C419FC68BF7C079316202076D96C2E5AC4B05ADC2A7214EA6B07FB8B7E" ascii wide nocase
        $note = "README-CONTRACON" ascii wide nocase
        $brand = "CONTRACON" ascii wide
        $marker = "--marker--CONTRACON" ascii
    condition:
        filesize < 200MB and
        (
            $marker or
            (filesize < 256KB and ($mail or $tox) and ($brand or $note))
        )
}

rule Contracon_Krybit_EDRKiller_Published_SHA256
{
    meta:
        author = "Jarmi"
        description = "Published SHA-256 values: locker_phw8up.exe, locker_esxi, kry.exe, krybit_x64, krybit_arm, edr.exe."
        date = "2026-12-15"
        reference = "https://socradar.io/blog/contracon-ransomware-the-gentlemen-krybit/"
        confidence = "high"
        family = "Contracon/Krybit/GentleKiller-class"
    condition:
        filesize < 10MB and
        (
            hash.sha256(0, filesize) == "bb626ee6b8d82368f9e4cf08903d2b61d386303aa2ccf979140ce1c79268aac8" or // locker_phw8up.exe
            hash.sha256(0, filesize) == "470d681572ffde9b13e680d069be86bbba37120e4855e64efadc7aeb7cdf699d" or // locker_esxi
            hash.sha256(0, filesize) == "d99b72010c75b7cd1d90faee08c330d84364e9a846cc9f6232941cef4162c288" or // kry.exe
            hash.sha256(0, filesize) == "51589e0248f8362f2e5a99911ec6038e2551f6d5edc41b111a497258da6fffd0" or // krybit_x64
            hash.sha256(0, filesize) == "caa02afea04053865a394aa270cb44fac77d4e054ae9d0dd85d01e73541e0f3a" or // krybit_arm
            hash.sha256(0, filesize) == "14507130b07bba7199f96dc3da7aedfd230ec3bc3188378293cfb4c3314320c8"    // edr.exe
        )
}

rule Contracon_Staging_Toolkit_Script_Names
{
    meta:
        author = "Jarmi"
        description = "LOW confidence: text naming at least two scripts of the exposed Contracon affiliate staging toolkit (FortiOS secret decryption, ESXi/vCenter tooling, Veeam staging, locker launchers). Only file names are published."
        date = "2026-12-15"
        reference = "https://socradar.io/blog/contracon-ransomware-the-gentlemen-krybit/"
        confidence = "low"
        family = "Contracon"
    strings:
        // group A - FortiGate / ESXi / vCenter tooling
        $fg = "fg_decrypt_74.py" ascii wide
        $ep = "esxi_patch.py" ascii wide
        $vc = "vcenter_extract.py" ascii wide       // also matches inside ntfs_vcenter_extract.py
        $nt = "ntfs_vcenter_extract.py" ascii wide
        $ssh = "esxi_ssh_enable.py" ascii wide
        // group B - staging and impact launchers
        $st = "stage_veeam.ps1" ascii wide
        $sn = "deploy_sniff.sh" ascii wide
        $bl = "blitz_local.sh" ascii wide
        $bn = "push_banner.sh" ascii wide
    condition:
        filesize < 20MB and
        (
            (($fg or $ep or $vc or $nt or $ssh) and ($st or $sn or $bl or $bn)) or
            ($fg and ($ep or $vc or $ssh)) or
            ($ep and ($vc or $ssh)) or
            ($ssh and $vc) or
            ($st and ($sn or $bl or $bn)) or
            ($sn and ($bl or $bn)) or
            ($bl and $bn)
        )
}

rule Krybit_Exfil_Client_Protocol_Strings
{
    meta:
        author = "Jarmi"
        description = "LOW-medium confidence: Krybit exfiltration client (PE or ELF) carrying the published API endpoints, X-* header names, --max-batch-mb flag or YBRK container magic."
        date = "2026-12-15"
        reference = "https://socradar.io/blog/contracon-ransomware-the-gentlemen-krybit/"
        confidence = "low-medium"
        family = "Krybit"
    strings:
        $u1 = "/get_token" ascii wide
        $u2 = "/heartbeat" ascii wide
        $h1 = "X-Client-UID" ascii wide
        $h2 = "X-Token" ascii wide
        $h3 = "X-Batch-ID" ascii wide
        $f = "--max-batch-mb" ascii wide
        $magic = "YBRK" ascii
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and filesize < 20MB and
        (
            (($u1 or $u2) and ($h1 or $h2 or $h3)) or
            ($f and ($h1 or $h2 or $h3 or $magic))
        )
}
