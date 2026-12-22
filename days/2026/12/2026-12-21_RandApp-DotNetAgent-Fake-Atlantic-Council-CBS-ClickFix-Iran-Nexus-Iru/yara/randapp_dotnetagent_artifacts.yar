/*
  Title: RandApp / DotNetAgent - macOS LaunchAgent, macOS Mach-O and Windows script or task artifacts
  Author: Jarmi
  Date: 2026-12-21
  Reference: https://thehackernews.com/2026/12/suspected-iranian-hackers-use-fake.html (Iru, 2026-12-18)
  Scope:
  Built ONLY from names and paths published in the reporting. NO sample was reviewed, so string presence and encoding inside the
  binaries are assumptions. .NET Native AOT usually keeps string literals as UTF-16, hence "ascii wide". Silence does not clear a host.
  Expect hits on threat reports, detection content (this repository included) and incident response notes.
  Rule 1: LaunchAgent property list (text or binary). Medium confidence.
  Rule 2: Mach-O file with the DotNetAgent C2 path set or install names. Low confidence.
  Rule 3: Windows script, stager or task XML that names the reported persistence chain. Low confidence.
*/

rule RandApp_DotNetAgent_LaunchAgent_Plist
{
    meta:
        author = "Jarmi"
        description = "macOS LaunchAgent property list used by the DotNetAgent backdoor of campaign RandApp"
        date = "2026-12-21"
        reference = "https://thehackernews.com/2026/12/suspected-iranian-hackers-use-fake.html"
        confidence = "medium"
        family = "DotNetAgent"
    strings:
        $fmt_xml = "<plist" ascii
        $fmt_bin = "bplist00" ascii
        $label = "com.updatechecker.myrandapp" ascii wide
        $path = "updatecheckerApp/myrandapp" ascii wide
        $log_out = "/tmp/updatechecker.out" ascii wide
        $log_err = "/tmp/updatechecker.err" ascii wide
    condition:
        filesize < 64KB and
        ($fmt_xml or $fmt_bin) and
        ($label or $path or ($log_out and $log_err))
}

rule RandApp_DotNetAgent_MachO_Strings
{
    meta:
        author = "Jarmi"
        description = "Mach-O binary with DotNetAgent C2 paths or install names (strings from public reporting, no sample reviewed)"
        date = "2026-12-21"
        reference = "https://thehackernews.com/2026/12/suspected-iranian-hackers-use-fake.html"
        confidence = "low"
        family = "DotNetAgent"
    strings:
        $uri_task = "/edr/pathG" ascii wide
        $uri_result = "/edr/pathC" ascii wide
        $uri_download = "/edr/pathD" ascii wide
        $uri_upload = "/edr/pathU" ascii wide
        $label = "com.updatechecker.myrandapp" ascii wide
        $dir = "updatecheckerApp" ascii wide
        $name = "DotNetAgent" ascii wide
        $cookie = "Cookie: xyt" ascii wide
    condition:
        filesize < 60MB and
        (uint32(0) == 0xfeedfacf or uint32be(0) == 0xcafebabe) and
        (
            ($uri_task and $uri_result) or
            ($uri_download and $uri_upload) or
            $label or
            ($dir and $name) or
            ($cookie and ($uri_task or $uri_result or $uri_download or $uri_upload))
        )
}

rule RandApp_Windows_Persistence_Script_Or_Task
{
    meta:
        author = "Jarmi"
        description = "Script, stager or task XML that names the RandApp Windows persistence chain (DataExchangeHost, umpdc.dll, comdll.dll, COM hijack CLSID)"
        date = "2026-12-21"
        reference = "https://thehackernews.com/2026/12/suspected-iranian-hackers-use-fake.html"
        confidence = "low"
        family = "RandApp"
    strings:
        $host = "DataExchangeHost.exe" ascii wide nocase
        $dll_main = "umpdc.dll" ascii wide nocase
        $dll_com = "comdll.dll" ascii wide nocase
        $task = "Check System Updates" ascii wide nocase
        $clsid = "58FB76B9-AC85-4E55-AC04-427593B1D060" ascii wide nocase
        $progdata = "ProgramData" ascii wide nocase
    condition:
        filesize < 1MB and
        (
            ($task and $host) or
            ($clsid and $dll_com) or
            ($host and $dll_main and $progdata)
        )
}
