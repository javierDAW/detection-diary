/*
  Title: Patchwork (India-nexus) - LNK stager, MinGW side-loading loaders and BADNEWS / Protego network strings
  Author: Jarmi
  Date: 2026-12-07
  Reference: Group-IB "Patchwork Exposed: Revealing the Tradecraft and Operations" (2026-12-03, Faraz Ali, Mansour Alhmoud)
  Notes:
    - All strings come from the published report (command fragments, export name, file names, beacon paths, domains, lure text).
      No sample bytes were inspected and no compilation was run: treat as untested triage content.
    - LNK command lines are usually stored as UTF-16LE, hence "wide". Obfuscation changes per campaign.
    - The BADNEWS payload is decrypted in memory (AES-256 via CryptDecrypt, XOR+RC4 over data appended to a PNG, or a separate data
      file), so rule 3 is aimed at memory dumps / unpacked payloads; on disk the strings are expected to be encrypted.
    - "Mingw-w64 runtime failure" is a generic toolchain artifact of MinGW builds, not a Patchwork indicator on its own; it is only
      used together with Patchwork-specific strings.
    - Reference sample SHA256 (from the report, not embedded as conditions): LNK be0a57397f20f03e642357dbb33ed0455d18cd999e94f8547bc3202e3d73d3ac,
      cef_frame loader 2e96a97fe4567644496707b21e8f56dab4d73ce2c233ae468dc9e51bb6bd7225, libcef loader
      9e97ed6a733f9592bbd3d27af754967dd2c421b0ea4d0a17c0134e21e545f656, implant 5dc55f319326417ef66a69045feee207a062b4120a74877e3f4f30eaf61ae5cf.
    - Domains and paths age; re-validate before using hits for blocking decisions.
*/

rule Patchwork_LNK_Obfuscated_PowerShell_Stager
{
    meta:
        author = "Jarmi"
        description = "Patchwork LNK inside password-protected RAR: obfuscated PowerShell / cmd stager with empty-quote split cmdlets, where p*s*ll.?x? lookup, padded extensions or Pester.bat proxy, writing to C:\\Users\\Public or C:\\Windows\\Tasks. Untested."
        date = "2026-12-07"
        reference = "Group-IB Patchwork Exposed (2026-12-03)"
        confidence = "medium"
        family = "Patchwork LNK stager"
        hash = "be0a57397f20f03e642357dbb33ed0455d18cd999e94f8547bc3202e3d73d3ac"
    strings:
        // obfuscated cmdlet fragments
        $o1 = "iw''r" ascii wide nocase
        $o2 = "s''ap''s" ascii wide nocase
        $o3 = "g''cm sch" ascii wide nocase
        $o4 = "e''r''a''s''e" ascii wide nocase
        $o5 = "wg''et" ascii wide nocase
        $o6 = "where p*s*ll.?x?" ascii wide nocase
        // padded extensions stripped with -replace
        $p1 = ".ezxzez" ascii wide nocase
        $p2 = ".dylyly" ascii wide nocase
        $p3 = ".dzlzlz" ascii wide nocase
        // Pester.bat proxy execution
        $pester = "Pester\\3.4.0\\bin\\Pester.bat" ascii wide nocase
        // context
        $prog = "ProgressPreference" ascii wide nocase
        $dir1 = "Users\\Public" ascii wide nocase
        $dir2 = "Windows\\Tasks" ascii wide nocase
    condition:
        uint32(0) == 0x0000004C and filesize < 200KB and
        (
            ($o1 or $o2 or $o3 or $o4 or $o5 or $o6) or
            ($p1 or $p2 or $p3) or
            ($pester and ($dir1 or $dir2)) or
            ($prog and ($dir1 or $dir2))
        )
}

rule Patchwork_MinGW_SideLoad_Loader_DLL
{
    meta:
        author = "Jarmi"
        description = "Patchwork MinGW-built side-loading loader DLL (cef_frame.dll exporting TbsAppInstance, libcef.dll, SAMLIB.dll, jli.dll, libvlc.dll, APPWIZ.cpl, SystemSettings.dll, cortana.dll) that reads an encrypted companion file and decrypts BADNEWS in memory. Untested."
        date = "2026-12-07"
        reference = "Group-IB Patchwork Exposed (2026-12-03)"
        confidence = "medium"
        family = "Patchwork BADNEWS loader"
        hash1 = "2e96a97fe4567644496707b21e8f56dab4d73ce2c233ae468dc9e51bb6bd7225"
        hash2 = "9e97ed6a733f9592bbd3d27af754967dd2c421b0ea4d0a17c0134e21e545f656"
    strings:
        $exp = "TbsAppInstance" ascii
        $mingw = "Mingw-w64 runtime failure" ascii
        $api = "CryptDecrypt" ascii
        // encrypted companion files named in the report
        $f1 = "cef.md" ascii wide nocase
        $f2 = "Nvidia.png" ascii wide nocase
        $f3 = "readme.DAT" ascii wide nocase
        $f4 = "Cisco.lib" ascii wide nocase
        $f5 = "Update.dat" ascii wide nocase
        $f6 = "sys.ini" ascii wide nocase
        $f7 = "editor.dat" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and filesize < 5MB and
        (
            ($exp and ($mingw or $api or $f1)) or
            ($mingw and ($f1 or $f2 or $f3 or $f4 or $f5 or $f6 or $f7) and ($api or $exp))
        )
}

rule Patchwork_BADNEWS_Protego_Network_Strings_Memory
{
    meta:
        author = "Jarmi"
        description = "Patchwork BADNEWS implant (uid= / cuud= / couth= POST loops to two-segment random .php paths) and Protego downloader (msdtc32.exe, fake 'Optional update delivery is not working.' error, wtechnote.org path) - beacon paths, C2 domains and IP-lookup services, for memory dumps or unpacked payloads. Untested."
        date = "2026-12-07"
        reference = "Group-IB Patchwork Exposed (2026-12-03)"
        confidence = "high"
        family = "BADNEWS / Protego"
        hash = "5dc55f319326417ef66a69045feee207a062b4120a74877e3f4f30eaf61ae5cf"
    strings:
        // BADNEWS beacon paths
        $u1 = "/sXwc0Gznwd3F/C3gwzSFOY0YX.php" ascii wide
        $u2 = "/uBF7J3Oasiut/pE7rAq5Rz02L.php" ascii wide
        $u3 = "/SqX55Z32TtCh/oA3gW185qmtI.php" ascii wide
        $u4 = "/tHjFCiMNw5Bs/H7OG7pFMzFh5.php" ascii wide
        $u5 = "/A2Di9b0OMuxQ/fh4rfnHdEOr4.php" ascii wide
        // Protego path and lure error
        $pr1 = "/c019e2b6b055-48d2/a5c5a153b6caddd7.php" ascii wide
        $pr2 = "Optional update delivery is not working." ascii wide
        // C2 domains
        $d1 = "secscience.org" ascii wide nocase
        $d2 = "graypark.org" ascii wide nocase
        $d3 = "metaslate.org" ascii wide nocase
        $d4 = "techmomentum.org" ascii wide nocase
        $d5 = "techoption.org" ascii wide nocase
        $d6 = "webmajic.org" ascii wide nocase
        $d7 = "wtechnote.org" ascii wide nocase
        $d8 = "asiannetmark.org" ascii wide nocase
        // BADNEWS POST parameters (generic alone) and IP-lookup services
        $k1 = "cuud=" ascii wide
        $k2 = "couth=" ascii wide
        $k3 = "uid=" ascii wide
        $ip1 = "myexternalip.com" ascii wide nocase
        $ip2 = "api.iplocation.net" ascii wide nocase
        $ip3 = "api.ipify.org" ascii wide nocase
    condition:
        filesize < 20MB and
        (
            ($u1 or $u2 or $u3 or $u4 or $u5 or $pr1) or
            ($pr2 and ($d7 or $ip3)) or
            (($d1 or $d2 or $d3 or $d4 or $d5 or $d6 or $d7 or $d8) and ($k1 or $k2 or $k3 or $ip1 or $ip2 or $ip3)) or
            ($k1 and $k2 and $k3 and ($ip1 or $ip2))
        )
}
