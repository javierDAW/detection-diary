/*
  Title: PavinLoader - MSBuild UsingTask project file and trojanized PhoneNumbers.dll (libphonenumber-csharp) - generic rules
  Author: Jarmi
  Date: 2026-11-27
  Reference: Netskope Threat Labs 2026-11-19 "Inside PavinLoader's New Chain" (https://threatlabs.netskope.com/blog/2026/11/inside-pavinloader)
  Scope: Rule 1 targets the MSBuild project dropped next to the renamed MSBuild (NovosUpdater.csproj in the analysed build,
  FileController.csproj in the Dropbox variant) that declares an inline UsingTask loading a local DLL. Rule 2 targets the
  trojanized libphonenumber-csharp 8.12.38 build (PhoneNumbers.dll) that carries a custom 256-opcode VM whose bytecode sits in
  a ~21.6 MB embedded resource. Strings are limited to names published by Netskope; exact XML formatting of the project was not
  published, so rule 1 uses tolerant regexes. Known hashes (not matched here, see iocs.csv): PhoneNumbers.dll
  a53311077a63b1799c8741a490f3dcc5590ea44aea2afd52a7d5c4e0f60c853b.
*/

rule PavinLoader_MSBuild_UsingTask_Project_Generic
{
    meta:
        author = "Jarmi"
        description = "MSBuild project file declaring an inline UsingTask that loads PhoneNumbers.Internal.DelegatingHandler from a local PhoneNumbers.dll, or a local Rebus.dll in a Default target, as used by the PavinLoader NovosUpdater / FileController chain"
        date = "2026-11-27"
        reference = "https://threatlabs.netskope.com/blog/2026/11/inside-pavinloader"
        confidence = "medium"
        family = "PavinLoader"
    strings:
        $proj = "<Project" ascii nocase
        $using = "<UsingTask" ascii nocase
        $task = "PhoneNumbers.Internal.DelegatingHandler" ascii
        $asm1 = /AssemblyFile\s*=\s*"PhoneNumbers\.dll"/ ascii nocase
        $asm2 = /AssemblyFile\s*=\s*"Rebus\.dll"/ ascii nocase
        $target = /<Target\s+Name\s*=\s*"Default"/ ascii nocase
    condition:
        filesize < 64KB and
        $proj and $using and
        ($task or $asm1 or ($asm2 and $target))
}

rule PavinLoader_Trojanized_PhoneNumbers_DLL_Generic
{
    meta:
        author = "Jarmi"
        description = "Trojanized libphonenumber-csharp PhoneNumbers.dll carrying the PavinLoader DelegatingHandler task type and loader primitives (gzip, Assembly.Load) next to a large embedded VM bytecode resource; size bound reflects the ~21.6 MB resource"
        date = "2026-11-27"
        reference = "https://threatlabs.netskope.com/blog/2026/11/inside-pavinloader"
        confidence = "medium"
        family = "PavinLoader"
    strings:
        $ns = "PhoneNumbers.Internal" ascii
        $type = "DelegatingHandler" ascii
        $lib = "PhoneNumbers.dll" ascii
        $msb1 = "Microsoft.Build.Framework" ascii
        $msb2 = "Microsoft.Build.Utilities" ascii
        $ld1 = "GZipStream" ascii
        $ld2 = "FromBase64String" ascii
        $ld3 = "Load" ascii
        $ld4 = "HttpWebRequest" ascii
        $ld5 = "HttpClient" ascii
    condition:
        uint16(0) == 0x5A4D and
        filesize > 15MB and filesize < 40MB and
        $ns and $type and $lib and
        ($msb1 or $msb2) and
        ($ld1 or $ld2) and $ld3 and ($ld4 or $ld5)
}
