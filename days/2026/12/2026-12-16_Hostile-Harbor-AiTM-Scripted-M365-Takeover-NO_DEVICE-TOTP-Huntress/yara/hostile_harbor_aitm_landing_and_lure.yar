/*
  Title: Hostile Harbor AiTM phishing kit (Huntress, 2026-12-14) - landing page HTML and prompt=none lure links
  Author: Jarmi
  Date: 2026-12-16
  Reference: https://www.huntress.com/blog/hostile-harbor-phishing-kit
  Scope: No kit source or sample hash is published. Both rules are built only from strings Huntress published.
  Rule 1 targets saved landing-page HTML (proxy captures, HAR exports, browser cache, sandbox downloads): the two Cloudflare
  Turnstile sitekeys used by the kit (0x4AAAAAAGc1gJnWBL7SJbiQ current, 0x4AAAAAAGITpg_VPGvwV4G9 earlier) and the anti-analysis
  redirect to href.li/?{site}#devtools-detected. Limitations: the PHP backend is server-side and never reaches disk; the page
  served to a datacenter visitor or a flagged sandbox may be a decoy; the 45 hidden characters scattered through the
  "Please wait" text defeat plain-text matching of that string, so it is NOT used; a new sitekey breaks the rule.
  Rule 2 targets lure emails (.eml / .msg exports) and URL lists: a Microsoft oauth2/v2.0/authorize link with prompt=none and one
  of the eleven published lure-app client ID prefixes (full GUIDs not published). Limitations: links wrapped by SendGrid, Google,
  Smartsheet or OneDrive first hops, Safe Links rewriting or base64 bodies hide the strings; quoted-printable "=3D" is covered.
*/

rule Hostile_Harbor_AiTM_Landing_Page_Turnstile_Devtools
{
    meta:
        author = "Jarmi"
        description = "Saved HTML of a Hostile Harbor AiTM landing page: published Cloudflare Turnstile sitekeys, or the href.li devtools-detected anti-analysis redirect next to a Turnstile widget."
        date = "2026-12-16"
        reference = "https://www.huntress.com/blog/hostile-harbor-phishing-kit"
        confidence = "medium"
        family = "Hostile Harbor (RedLogin variant) AiTM kit"
    strings:
        $sk_current = "0x4AAAAAAGc1gJnWBL7SJbiQ" ascii wide
        $sk_earlier = "0x4AAAAAAGITpg_VPGvwV4G9" ascii wide
        $devtools = "#devtools-detected" ascii wide
        $hrefli = "href.li/?" ascii wide
        $turnstile = "challenges.cloudflare.com/turnstile" ascii wide
    condition:
        filesize < 3MB and
        ($sk_current or $sk_earlier or ($hrefli and $devtools) or ($turnstile and $devtools))
}

rule Hostile_Harbor_AiTM_Lure_Prompt_None_Authorize_Link
{
    meta:
        author = "Jarmi"
        description = "Lure email or URL list with a Microsoft oauth2/v2.0/authorize link using prompt=none and a published Hostile Harbor lure-app client ID prefix (failure redirect bounce to the attacker landing page)."
        date = "2026-12-16"
        reference = "https://www.huntress.com/blog/hostile-harbor-phishing-kit"
        confidence = "medium"
        family = "Hostile Harbor (RedLogin variant) AiTM kit"
    strings:
        $authorize = "oauth2/v2.0/authorize" ascii wide nocase
        $pn = "prompt=none" ascii wide nocase
        $pn_qp = "prompt=3Dnone" ascii wide nocase
        $a01 = "9579c895" ascii wide nocase
        $a02 = "5d441f36" ascii wide nocase
        $a03 = "28e2122d" ascii wide nocase
        $a04 = "3b85114c" ascii wide nocase
        $a05 = "71489ddd" ascii wide nocase
        $a06 = "4b121d9e" ascii wide nocase
        $a07 = "801b82e7" ascii wide nocase
        $a08 = "db2d8342" ascii wide nocase
        $a09 = "0c017aa1" ascii wide nocase
        $a10 = "3957808d" ascii wide nocase
        $a11 = "b427f22f" ascii wide nocase
    condition:
        filesize < 15MB and
        $authorize and ($pn or $pn_qp) and
        ($a01 or $a02 or $a03 or $a04 or $a05 or $a06 or $a07 or $a08 or $a09 or $a10 or $a11)
}
