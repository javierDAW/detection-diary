/*
  Title: Demon Cookies Microsoft 365 AiTM kit - client-side page code, calendar lure and operator panel strings
  Author: Jarmi
  Date: 2026-12-23
  Reference: ZeroBEC, "Inside Demon Cookies, a New Microsoft 365 AiTM Phishing Kit" (2026-12-22)
  Scope:
  Built from strings published by ZeroBEC, without a copy of the files. Not tested on a real sample.
  Names shared with the DEBULL kit (API_BASE, SESSION_DURATION_MS and others) and the file name office_poll.php are only used together
  with a string that is more specific to Demon Cookies.
  Scan saved pages, browser cache, extracted attachments and calendar files. Decode email first: base64 MIME parts and compressed PDF
  objects hide these strings. Minified or renamed code will not match.
*/

rule Demon_Cookies_SecureShare_Client_Side_Code
{
    meta:
        author = "Jarmi"
        description = "HTML or JavaScript of the Demon Cookies fake e-sign page that creates and checks its code in the browser"
        date = "2026-12-23"
        reference = "https://zerobec.com/blog/demon-cookies-microsoft-365-aitm-phishing-kit"
        confidence = "medium"
        family = "DemonCookies"
    strings:
        $active_sid = "secureshare_active_sid" ascii wide
        $record_key = "secureshare_client_" ascii wide
        $generate = "generateCodeClientSide" ascii wide
        $verify = "verifyClientSide" ascii wide
        $save = "saveClientSession" ascii wide
        $poll = "office_poll.php" ascii wide
        $duration = "SESSION_DURATION_MS" ascii wide
        $landing = "f1maimigp.com" ascii wide nocase
        $host = "noacss.pk" ascii wide nocase
    condition:
        filesize < 2MB and
        (
            ($active_sid and $record_key) or
            (($active_sid or $record_key) and ($generate or $verify or $save or $poll or $duration)) or
            ($generate and ($verify or $save)) or
            ($poll and ($landing or $host))
        )
}

rule Demon_Cookies_Calendar_Lure_ICS
{
    meta:
        author = "Jarmi"
        description = "iCalendar content that carries the published Demon Cookies document host or path"
        date = "2026-12-23"
        reference = "https://zerobec.com/blog/demon-cookies-microsoft-365-aitm-phishing-kit"
        confidence = "medium"
        family = "DemonCookies"
    strings:
        $ics = "BEGIN:VCALENDAR" ascii nocase
        $path = "/dev/assets/hgh/esign" ascii nocase
        // iCalendar folding inserts a line break plus one space or tab; the source saw host and path on different lines
        $folded = /noacss\.pk\/?\r?\n[ \t]\/?dev\/assets/ ascii nocase
        $host = "noacss.pk" ascii nocase
    condition:
        filesize < 5MB and
        $ics and ($path or $folded or $host)
}

rule Demon_Cookies_Operator_Panel_Page
{
    meta:
        author = "Jarmi"
        description = "Saved page or response body of the Demon Cookies operator panel. For infrastructure triage, not expected on endpoints."
        date = "2026-12-23"
        reference = "https://zerobec.com/blog/demon-cookies-microsoft-365-aitm-phishing-kit"
        confidence = "medium"
        family = "DemonCookies"
    strings:
        $version = "DEMON v3.5.9" ascii wide
        $title = "Cookies Panel" ascii wide
        $prefix = /DEMON v[0-9]{1,2}\.[0-9]{1,2}(\.[0-9]{1,3})?/ ascii wide
    condition:
        filesize < 2MB and
        ($version or ($prefix and $title))
}
