/*
  Title: SnowSoul / QingLong / United Legion extortion operation (Check Point, 2026-12-03) - ransom note content, PRIN encrypted-file marker,
         published executable hashes
  Author: Jarmi
  Date: 2026-12-08
  Reference: https://blog.checkpoint.com/security/snowsoul-brings-multiple-ransomware-lockers-under-a-new-extortion-brand/
             https://cybersecuritynews.com/snowsoul-ransomwareyou/ ; https://intel.threadlinqs.com/threat/TL-2026-7595
  Scope:
  Rule 1 matches ransom notes (SnowSoul.txt / qinglong.txt / Qinglong.txt) and any text that embeds the published contact set: extortion
  mailboxes, qTox IDs, Discord handle and the onion leak / contact host. High confidence. Note wording is not published verbatim, so
  the rule keys only on contacts and brand names, not on phrasing.
  Rule 2 matches the "PRIN" v3 encrypted-file marker reported by Threadlinqs (bytes 50 52 49 4E 00 03). LOW confidence: the marker is
  inherited from the public Prince-Ransomware lineage and is explicitly NOT unique to this operation. The PRIN v4 marker bytes were not
  published and are not covered. Use it to triage which files on a victim host were processed, not to attribute.
  Rule 3 matches the seven published executable SHA-256 values (two .NET SnowSoul, one Go SnowSoul derived from Prince-Ransomware, two
  Go QingLong v3, one Go QingLong v4 with Kyber768, one historical sample). No byte-level strings from the binaries were published.
*/

import "hash"

rule SnowSoul_QingLong_Ransom_Note_Contacts
{
    meta:
        author = "Jarmi"
        description = "Ransom note or text file carrying the published SnowSoul / QingLong / United Legion contact set (mailboxes, qTox IDs, Discord handle, onion host)."
        date = "2026-12-08"
        reference = "https://blog.checkpoint.com/security/snowsoul-brings-multiple-ransomware-lockers-under-a-new-extortion-brand/"
        confidence = "high"
        family = "SnowSoul/QingLong"
    strings:
        $m1 = "qingtam@proton.me" ascii wide nocase
        $m2 = "snowsoul@mail2tor.co" ascii wide nocase
        $m3 = "troyaekl@proton.me" ascii wide nocase
        $m4 = "12ddsqb@protonmail.com" ascii wide nocase
        $m5 = "qinglong@onionmail.org" ascii wide nocase
        $l1 = "troyal@tutamail.com" ascii wide nocase
        $l2 = "troyal1@tutamail.com" ascii wide nocase
        $l3 = "theroyalt@onionmail.org" ascii wide nocase
        $l4 = "theryoa9@tutamail.com" ascii wide nocase
        $l5 = "troyaekl@tutamail.com" ascii wide nocase
        $discord = "theroyalteam963" ascii wide nocase
        $tox1 = "526ABCCA94B1043037D633BDC8DC42C0561A0CC9851D7D2B009375652C33C16E0F2AAFB96A8B" ascii wide nocase
        $tox2 = "2383E6FB5C55CA86EE55B4A278170EF97A0D2B57FDEDFDBD888B151F9E62EA097429A2461128" ascii wide nocase
        $onion = "torpje7g4vkxiqgc473dro7onbpkgmryhj6jd67anwy5jh7jknsjuzid" ascii wide nocase
        $b1 = "SnowSoul" ascii wide nocase
        $b2 = "qinglong" ascii wide nocase
    condition:
        filesize < 256KB and uint16(0) != 0x5A4D and
        (
            ($tox1 or $tox2 or $onion) or
            (($m1 or $m2 or $m3 or $m4 or $m5 or $l1 or $l2 or $l3 or $l4 or $l5 or $discord) and ($b1 or $b2))
        )
}

rule Prince_Lineage_PRIN_v3_Encrypted_File_Marker
{
    meta:
        author = "Jarmi"
        description = "LOW confidence triage rule: file carrying the PRIN v3 encrypted-file marker (50 52 49 4E 00 03) reported for QingLong / SnowSoul builds. Inherited from the public Prince-Ransomware lineage; not unique to this operation. Use to scope affected files on a victim host."
        date = "2026-12-08"
        reference = "https://intel.threadlinqs.com/threat/TL-2026-7595"
        confidence = "low"
        family = "Prince-lineage (SnowSoul/QingLong)"
    strings:
        $prin_v3 = { 50 52 49 4E 00 03 }
    condition:
        filesize > 6 and uint16(0) != 0x5A4D and
        $prin_v3  // marker offset is not published, so match anywhere in the file
}

rule SnowSoul_QingLong_Published_Executable_Hashes
{
    meta:
        author = "Jarmi"
        description = "Exact SHA-256 match on the seven published SnowSoul / QingLong executables (two .NET SnowSoul, Go SnowSoul Prince-derived, two Go QingLong v3, Go QingLong v4 Kyber768, one historical sample)."
        date = "2026-12-08"
        reference = "https://cybersecuritynews.com/snowsoul-ransomwareyou/"
        confidence = "high"
        family = "SnowSoul/QingLong"
    condition:
        uint16(0) == 0x5A4D and filesize < 50MB and
        (
            hash.sha256(0, filesize) == "3408763918356dd0440b3cedbb4a0e2d20c509e004e87963499f23c9da620b24" or
            hash.sha256(0, filesize) == "86170f0bdbd542e3464b459a48b62f29cd62537505efa0b8f80ba856b7727068" or
            hash.sha256(0, filesize) == "6d80ce152922b693b11f77619b96bb5b2e8f45b4128f4f8ee815c8e12343d93f" or
            hash.sha256(0, filesize) == "3505d5259348aae88fb042e05cb12cdef5f9a1ca2354ee8abb18e43ac5b1e536" or
            hash.sha256(0, filesize) == "4c579c18f434c8a54fa57ed243fbf204933e5e7a2480d6490bae5588a731c931" or
            hash.sha256(0, filesize) == "427d4bbd668be7741748b60a4dedaf9c862713acc62d28936281764ca5760c26" or
            hash.sha256(0, filesize) == "71db44ccaa100fc6cef923f069753f6258c807421b94a53e6ac6f01834f93b52"
        )
}
