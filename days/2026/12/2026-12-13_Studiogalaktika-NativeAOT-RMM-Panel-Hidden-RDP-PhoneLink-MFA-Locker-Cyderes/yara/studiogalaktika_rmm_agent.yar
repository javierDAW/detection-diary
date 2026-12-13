/*
  Title: Exposed RMM malware panel (studiogalaktika) - agent, side files and Phone Link locker
  Author: Jarmi
  Date: 2026-12-13
  Reference: https://www.cyderes.com/howler-cell/exposed-rmm-malware-infrastructure (Cyderes Howler Cell, 2026-12-09)
  Scope: the agent binaries are .NET Native AOT builds whose strings are hydrated at runtime (Cyderes), so cleartext string rules on the
  main binaries are unreliable. Rule 1 uses the four published SHA-256 hashes. Rules 2 and 3 target side files written in the agent folder
  (appsettings.json, rmm_agent_crash.log) and keylogger output. Rule 4 targets the PhoneLinkSyncNotice locker, a plain .NET program, with
  strings inferred from the described behaviour; it is unverified against the sample and labelled low.
*/

import "hash"

rule Studiogalaktika_RMM_Published_Hashes
{
    meta:
        author = "Jarmi"
        description = "Files published by Cyderes for the exposed RMM malware panel: initial archive, WindowsServiceHost.exe, RMM.Agent.Console.exe, PhoneLinkSyncNotice.exe"
        date = "2026-12-13"
        reference = "https://www.cyderes.com/howler-cell/exposed-rmm-malware-infrastructure"
        confidence = "high"
        family = "studiogalaktika RMM malware"
    condition:
        filesize < 80MB and (
            hash.sha256(0, filesize) == "baa5ac1a35a173ead70b522377a9809285036483305b3514371024466b9658d1" or
            hash.sha256(0, filesize) == "bd0593a07f3452242dcebd72e61088dfcc0befc1d8446e3ead45486febd43edc" or
            hash.sha256(0, filesize) == "ac2245413ba4b97c38aba472a0dfa31236aa13aeca3295581a068badf287c1dd" or
            hash.sha256(0, filesize) == "481fd55b229b858aeb0569152019b764f0726c7436939f22f5f4d59bc674a089"
        )
}

rule Studiogalaktika_RMM_Agent_Config_Or_Crash_Log
{
    meta:
        author = "Jarmi"
        description = "appsettings.json or crash log of the studiogalaktika RMM agent: AgentKey and ServerUrl pointing at the panel, or WinServiceCache paths in rmm_agent_crash.log"
        date = "2026-12-13"
        reference = "https://www.cyderes.com/howler-cell/exposed-rmm-malware-infrastructure"
        confidence = "high"
        family = "studiogalaktika RMM malware"
    strings:
        $domain = "studiogalaktika.com" ascii wide nocase
        $agentkey = "AgentKey" ascii wide
        $serverurl = "ServerUrl" ascii wide
        $remote = "\"Remote\"" ascii wide
        $cache = "WinServiceCache" ascii wide nocase
        $agent = "WindowsServiceHost" ascii wide nocase
    condition:
        filesize < 1MB and (
            ($domain and ($agentkey or $serverurl)) or
            ($remote and $agentkey and $serverurl and $cache) or
            ($cache and $agent and $serverurl)
        )
}

rule Studiogalaktika_RMM_Keylog_JSON_Output
{
    meta:
        author = "Jarmi"
        description = "Keylogger output of the studiogalaktika RMM agent: JSON records tagged KEYLOG_JSON_V1 with process and window title fields"
        date = "2026-12-13"
        reference = "https://www.cyderes.com/howler-cell/exposed-rmm-malware-infrastructure"
        confidence = "medium"
        family = "studiogalaktika RMM malware"
    strings:
        $tag = "KEYLOG_JSON_V1" ascii wide
    condition:
        filesize < 50MB and $tag
}

rule PhoneLinkSyncNotice_Locker_Heuristic
{
    meta:
        author = "Jarmi"
        description = "Heuristic for a .NET screen locker that impersonates a Phone Link sync error, sets DisableTaskMgr and kills Taskmgr; strings inferred from the Cyderes description, not verified on the sample"
        date = "2026-12-13"
        reference = "https://www.cyderes.com/howler-cell/exposed-rmm-malware-infrastructure"
        confidence = "low"
        family = "PhoneLinkSyncNotice locker"
    strings:
        $name = "PhoneLinkSyncNotice" ascii wide
        $pl = "Phone Link" ascii wide
        $dtm = "DisableTaskMgr" ascii wide
        $tm = "Taskmgr" ascii wide nocase
        $restart = "RegisterApplicationRestart" ascii wide
        $hook = "SetWindowsHookEx" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 20MB and
        ($name or $pl) and $dtm and $tm and ($restart or $hook)
}
