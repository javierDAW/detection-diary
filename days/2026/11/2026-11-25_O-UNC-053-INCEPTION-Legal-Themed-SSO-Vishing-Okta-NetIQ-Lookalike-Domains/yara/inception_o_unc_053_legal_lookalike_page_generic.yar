/*
  Title: O-UNC-053 / INCEPTION legal-themed SSO vishing lookalike pages - GENERIC hunting rules for captured HTML
  Author: Jarmi
  Date: 2026-11-25
  Reference: The Hacker News 2026-11-24 "Okta Links ShinyHunters-Associated Vishing Group to New INCEPTION Data Leak Site" (https://thehackernews.com/)
  Reference: https://www.okta.com/blog/threat-intelligence/behind-the-scenes-of-a-vishing-operation/
  Scope: No kit sample, page source, hash or URL path was published. These rules target CAPTURED pages only (saved HTML from a proxy,
  sandbox, urlscan-style crawler or browser cache) and combine identity-provider sign-in markers (Okta Sign-In Widget, NetIQ / OpenText
  Access Manager) with legal-themed lookalike hostname patterns reported for the cluster (legal-<target>.com, legaldept-<target>.com,
  law-<target>.com, <target>-legal.com, <target>.legal). Real IdP pages served from your own tenant will match the IdP markers but not
  the hostname patterns. Confidence low; use for triage of collected pages, not for blocking.
*/

rule O_UNC_053_Legal_Lookalike_Okta_SignIn_Page_Generic
{
    meta:
        author = "Jarmi"
        description = "GENERIC: HTML page carrying Okta Sign-In Widget markers together with a legal-themed lookalike hostname (legal-<brand>.com, <brand>-legal.com, <brand>.legal) as reported for O-UNC-053 / INCEPTION vishing lures. Derived from described behavior, not from a sample."
        date = "2026-11-25"
        reference = "https://www.okta.com/blog/threat-intelligence/behind-the-scenes-of-a-vishing-operation/"
        confidence = "low"
        family = "O-UNC-053"
    strings:
        $html1 = "<html" ascii nocase
        $html2 = "<!doctype html" ascii nocase
        $okta1 = "okta-sign-in" ascii nocase
        $okta2 = "OktaSignIn" ascii
        $okta3 = "OktaAuth" ascii
        $okta4 = "okta-sign-in.min.js" ascii nocase
        $host1 = /https?:\/\/([a-z0-9-]+\.)?(legal|legaldept|law)-[a-z0-9-]{2,40}\.com/ nocase
        $host2 = /https?:\/\/([a-z0-9-]+\.)?[a-z0-9-]{2,40}-legal\.com/ nocase
        $host3 = /https?:\/\/([a-z0-9-]+\.)?[a-z0-9-]{2,40}\.legal[\/"' ]/ nocase
    condition:
        filesize < 2MB and
        ($html1 or $html2) and
        ($okta1 or $okta2 or $okta3 or $okta4) and
        ($host1 or $host2 or $host3)
}

rule O_UNC_053_Legal_Lookalike_NetIQ_AccessManager_Page_Generic
{
    meta:
        author = "Jarmi"
        description = "GENERIC: HTML page carrying NetIQ / OpenText Access Manager login markers together with a legal-themed lookalike hostname as reported for O-UNC-053 / INCEPTION vishing lures. Derived from described behavior, not from a sample."
        date = "2026-11-25"
        reference = "https://www.okta.com/blog/threat-intelligence/behind-the-scenes-of-a-vishing-operation/"
        confidence = "low"
        family = "O-UNC-053"
    strings:
        $html1 = "<html" ascii nocase
        $html2 = "<!doctype html" ascii nocase
        $nam1 = "NetIQ" ascii
        $nam2 = "Access Manager" ascii
        $nam3 = "/nidp/" ascii nocase
        $nam4 = "OpenText" ascii
        $host1 = /https?:\/\/([a-z0-9-]+\.)?(legal|legaldept|law)-[a-z0-9-]{2,40}\.com/ nocase
        $host2 = /https?:\/\/([a-z0-9-]+\.)?[a-z0-9-]{2,40}-legal\.com/ nocase
        $host3 = /https?:\/\/([a-z0-9-]+\.)?[a-z0-9-]{2,40}\.legal[\/"' ]/ nocase
    condition:
        filesize < 2MB and
        ($html1 or $html2) and
        (($nam1 and $nam2) or $nam3 or ($nam4 and $nam2)) and
        ($host1 or $host2 or $host3)
}
