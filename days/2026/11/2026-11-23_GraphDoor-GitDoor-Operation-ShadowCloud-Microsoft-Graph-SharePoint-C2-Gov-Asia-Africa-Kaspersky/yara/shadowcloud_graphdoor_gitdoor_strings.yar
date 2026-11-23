/*
  Title: Operation ShadowCloud - GraphDoor and GitDoor string-based hunting rules
  Author: Jarmi
  Date: 2026-11-23
  Reference: https://securelist.com/operation-shadowcloud-graphdoor/122005/
  Reference: https://securelist.com/operation-shadowcloud-gitdoor/122004/
  Scope: Built ONLY from strings published by Kaspersky GReAT (2026-11-17). No sample was analysed and the rules were not run against real files.
  Both implants are delivered encrypted (config.ini: custom Base64 + RC4 + XOR) and run from memory, and GraphDoor resolves APIs by DJB2 hash,
  so these strings are most likely visible in memory dumps or decrypted payloads, not in the on-disk config.ini. Whether each string is stored
  as ASCII or UTF-16 is not published, hence "ascii wide". Confidence low; use for memory / triage scanning, not for blocking.
*/

rule ShadowCloud_GraphDoor_Strings
{
    meta:
        author = "Jarmi"
        description = "GraphDoor (Microsoft Graph / SharePoint C2 backdoor) - published plug-in markers, config keys, commit message and path strings"
        date = "2026-11-23"
        reference = "https://securelist.com/operation-shadowcloud-graphdoor/122005/"
        confidence = "low"
        family = "GraphDoor"
    strings:
        $pipe = "\\\\.\\pipe\\p%lu" ascii wide
        $dir = "Intel_Log" ascii wide
        $commit = "commit from INSOMNIA" ascii wide
        $bof_kl = "bof-keylogger###" ascii wide
        $bof_scr = "bof-screenshot###" ascii wide
        $bof_pr = "bof-process###" ascii wide
        $lock = "log.lock" ascii wide
        $p_scr = "scr.ts" ascii wide
        $p_kl = "kl.ts" ascii wide
        $p_pr = "pr.ts" ascii wide
        $p_ch = "abchannel.ts" ascii wide
        $jsmap = ".js.map" ascii wide
        $k_dhj = "dhj_exe" ascii wide
        $k_exec = "execution_method" ascii wide
        $k_lock = "is_need_lock" ascii wide
        $k_ver = "client_version" ascii wide
    condition:
        filesize < 20MB and
        (
            ($bof_kl or $bof_scr or $bof_pr) or
            ($commit and ($jsmap or $pipe or $dir)) or
            (($k_dhj or $k_exec or $k_lock) and $k_ver and ($p_scr or $p_kl or $p_pr or $p_ch or $lock))
        )
}

rule ShadowCloud_GitDoor_Strings
{
    meta:
        author = "Jarmi"
        description = "GitDoor (GitHub issues/contents + Ably REST C2 backdoor) - published commit message, header, API paths, plug-in names and config keys"
        date = "2026-11-23"
        reference = "https://securelist.com/operation-shadowcloud-gitdoor/122004/"
        confidence = "low"
        family = "GitDoor"
    strings:
        $commit = "commit from INSOMNIA" ascii wide
        $csrf = "X-CSRF-TOKEN" ascii wide
        $repos = "/repos/" ascii wide
        $issues = "/issues" ascii wide
        $contents = "/contents" ascii wide
        $ably = "rest.ably.io" ascii wide
        $jsmap = ".js.map" ascii wide
        $p_scr = "scr.ts" ascii wide
        $p_pr = "pr.ts" ascii wide
        $p_ch = "channel.ts" ascii wide
        $k_dhj = "dhj_exe" ascii wide
        $k_exec = "execution_method" ascii wide
        $k_lock = "is_need_lock" ascii wide
        $k_ver = "client_version" ascii wide
    condition:
        filesize < 20MB and
        (
            ($commit and $repos and ($issues or $contents or $csrf)) or
            ($ably and $jsmap and ($repos or $csrf)) or
            (($k_dhj or $k_exec or $k_lock) and $k_ver and ($p_scr or $p_pr or $p_ch) and ($repos or $ably))
        )
}
