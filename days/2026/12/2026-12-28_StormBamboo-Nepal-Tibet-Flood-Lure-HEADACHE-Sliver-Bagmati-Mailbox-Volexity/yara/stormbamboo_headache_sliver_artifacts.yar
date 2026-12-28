/*
  Title: StormBamboo - HEADACHE loader strings and lure containers (hunting rules)
  Author: Jarmi
  Date: 2026-12-28
  Reference: https://thehackernews.com/2026/12/china-linked-hackers-use-nepal-tibet.html (Volexity, 2026-12-10)
  Scope:
  Built ONLY from names, paths and sizes published in the reporting. NO sample was reviewed. Volexity publishes hashes, the full IOC
  list and its own YARA rules in github.com/volexity/threat-intel; they could not be retrieved for this case, so no hash is used here.
  Prefer the vendor rules when you can get them. Silence does not clear a file. Expect hits on reports and detection content.
  Rule 1: PE with a delivery or C2 string. Low confidence: the real binary may obfuscate its configuration.
  Rule 2: large Word file with an embedded OLE object. Low confidence and noisy: hunting on mail attachments only, never blocking.
  Rule 3: lure names inside an OLE object, ZIP, gzip or tar container. Low confidence: needs a scanner that unpacks the DOCX, because
          the content of oleObject1.bin is normally compressed inside the document.
*/

rule StormBamboo_HEADACHE_PE_Config_Strings
{
    meta:
        author = "Jarmi"
        description = "PE file with a HEADACHE delivery or Sliver C2 name (strings from public reporting, no sample reviewed)"
        date = "2026-12-28"
        reference = "https://thehackernews.com/2026/12/china-linked-hackers-use-nepal-tibet.html"
        confidence = "low"
        family = "HEADACHE"
    strings:
        $host_blog = "blog.tibetanmonasteries.com" ascii wide nocase
        $host_file = "file.tibetanmonasteries.com" ascii wide nocase
        $host_cdn = "cdn.cloudshare.sbs" ascii wide nocase
        $path = "/?=21763" ascii wide
    condition:
        filesize < 20MB and
        uint16(0) == 0x5A4D and
        ($host_blog or $host_file or $host_cdn or $path)
}

rule StormBamboo_Hunt_DOCX_Large_Embedded_OLE_Object
{
    meta:
        author = "Jarmi"
        description = "Word OOXML file with word/embeddings/oleObject1.bin that is large or shows the Application Form name; the reported OLE object was 1.74 MB"
        date = "2026-12-28"
        reference = "https://securityonline.info/stormbamboo-nepal-flood-spear-phishing/"
        confidence = "low"
        family = "HEADACHE"
    strings:
        $embed = "word/embeddings/oleObject1.bin" ascii
        $document = "word/document.xml" ascii
        $inner = "Application Form" ascii wide nocase
    condition:
        // The 1 MB floor is an assumption: an archive inside the OLE object should compress little.
        filesize < 15MB and
        uint32(0) == 0x04034B50 and
        $embed and $document and
        ($inner or filesize > 1MB)
}

rule StormBamboo_Lure_Container_Names
{
    meta:
        author = "Jarmi"
        description = "OLE object, ZIP, gzip or tar container that carries a StormBamboo lure name in cleartext"
        date = "2026-12-28"
        reference = "https://thehackernews.com/2026/12/china-linked-hackers-use-nepal-tibet.html"
        confidence = "low"
        family = "HEADACHE"
    strings:
        $flood = "Information on the deceased" ascii wide nocase
        $form = "Application Form.zip" ascii wide nocase
        $tar = "ustar" ascii
    condition:
        filesize < 30MB and
        (
            (uint32be(0) == 0xD0CF11E0 and ($form or $flood)) or
            (uint32(0) == 0x04034B50 and $flood) or
            (uint16be(0) == 0x1F8B and $flood in (0..256)) or
            ($tar at 257 and $flood)
        )
}
