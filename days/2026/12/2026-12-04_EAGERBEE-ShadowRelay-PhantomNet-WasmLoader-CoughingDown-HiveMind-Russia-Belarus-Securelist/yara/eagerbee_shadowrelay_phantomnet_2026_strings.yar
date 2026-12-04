/*
  Title: EAGERBEE, ShadowRelay, PhantomNet 2026 (WasmLoader and plugins) and HelloNet tooling - published string markers
  Author: Jarmi
  Date: 2026-12-04
  Reference: https://securelist.com/eagerbee-phantomnet-2026-backdoors-hellonet/122145/ (Kaspersky Securelist, 2026-12-03)
  Scope: every string below is quoted in the Kaspersky report (function and export names, internal module names, debug paths,
  configuration values, usage text, batch file content). NOT TESTED against samples: Kaspersky publishes MD5 hashes only and no
  sample was available to the author. Several components are packed (imsman.dll is VMProtect protected), so on-disk files may
  not expose these strings; run the rules on memory dumps (for example the svchost.exe -k netsvcs -s Irmon process hosting
  HiveMind) as well as on disk. The PhantomNet backdoor assembles its plugin export names from parts, so rule 2 targets plugin
  DLLs, not the backdoor itself. Low to medium confidence; a hit is a lead, confirm with the MD5 list in kql/k3 and iocs.csv.
*/

rule WasmLoader_PhantomNet_2026_Function_Names_Or_Debug_Path
{
    meta:
        author = "Jarmi"
        description = "WasmLoader (mscoree.dll, Wasm3-based loader of PhantomNet 2026): imported Wasm function names, the SManger2025 debug path, or the DeviceSync path check. Untested against samples."
        date = "2026-12-04"
        reference = "https://securelist.com/eagerbee-phantomnet-2026-backdoors-hellonet/122145/"
        confidence = "medium"
        family = "WasmLoader / PhantomNet 2026"
    strings:
        $f_alloc = "alloc_exec_memory" ascii wide
        $f_write = "write_shellcode" ascii wide
        $f_exec = "execute_shellcode" ascii wide
        $f_set = "set_shellcode" ascii wide
        $f_aes = "decrypt_aes256" ascii wide
        $f_run = "run_with_decrypted_shellcode" ascii wide
        $dbg = "SManger2025\\code\\WasmLoader" ascii wide nocase
        $devsync = "DeviceSync" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 15MB and
        (
            $dbg or
            ($f_run and $f_aes and ($f_alloc or $f_write or $f_exec or $f_set)) or
            ($f_alloc and $f_write and $f_exec and $f_set) or
            ($devsync and $f_run and $f_exec)
        )
}

rule PhantomNet_2026_Plugin_Exports_Or_ExplorerManager
{
    meta:
        author = "Jarmi"
        description = "PhantomNet 2026 plugin DLL: the four plugin export names (RetrievePluginDetails, ObtainPluginCode, CreatePluginInstance, DestroyPluginInstance), the Code2025_LZ_2 plugin debug path, or the ExplorerManagerS.dll module with its TempExec_ one-time task prefix. Untested against samples."
        date = "2026-12-04"
        reference = "https://securelist.com/eagerbee-phantomnet-2026-backdoors-hellonet/122145/"
        confidence = "medium"
        family = "PhantomNet 2026 plugins"
    strings:
        $e_details = "RetrievePluginDetails" ascii
        $e_code = "ObtainPluginCode" ascii
        $e_create = "CreatePluginInstance" ascii
        $e_destroy = "DestroyPluginInstance" ascii
        $dbg = "Code2025_LZ_2\\code\\plugins" ascii wide nocase
        $em_mod = "ExplorerManagerS.dll" ascii wide nocase
        $em_task = "TempExec_" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 10MB and
        (
            ($e_details and $e_code and $e_create and $e_destroy) or
            $dbg or
            ($em_mod and $em_task)
        )
}

rule EAGERBEE_ShadowRelay_HelloNet_Published_Markers
{
    meta:
        author = "Jarmi"
        description = "EAGERBEE (zmm_tls_dll_v3.dll internal name, HiveMind module puredllHM2x64.dll with export Transfile), ShadowRelay (plugin_init/plugin_deinit/plugin_task exports, ##RRSET shell command, svcsvc plus OneDrive client application config, CryptoAxw.exe launcher), puh.exe usage text, or the ShadowRelay file-plugin self-deleting batch. Text and memory artefacts included. Untested against samples; VMProtect may hide strings on disk."
        date = "2026-12-04"
        reference = "https://securelist.com/eagerbee-phantomnet-2026-backdoors-hellonet/122145/"
        confidence = "low"
        family = "EAGERBEE / ShadowRelay / HelloNet"
    strings:
        $eb_int = "zmm_tls_dll_v3.dll" ascii wide nocase
        $eb_hm = "puredllHM2x64.dll" ascii wide nocase
        $eb_transfile = "Transfile" ascii
        $sr_init = "plugin_init" ascii
        $sr_deinit = "plugin_deinit" ascii
        $sr_task = "plugin_task" ascii
        $sr_rrset = "##RRSET" ascii wide
        $sr_svc = "svcsvc" ascii wide
        $sr_desc = "OneDrive client application" ascii wide
        $sr_exe = "CryptoAxw.exe" ascii wide nocase
        $sr_taxcom = "ProgramData\\Taxcom" ascii wide nocase
        $puh_usage = "Usage: %s [add|del] path [white|black]" ascii wide
        $bat_chcp = "chcp 65001" ascii
        $bat_start = "start \"\" /B" ascii
        $bat_del = "del %%0" ascii
    condition:
        filesize < 20MB and
        (
            $eb_int or
            ($eb_hm and $eb_transfile) or
            (uint16(0) == 0x5A4D and $sr_init and $sr_deinit and $sr_task) or
            (uint16(0) == 0x5A4D and $sr_rrset) or
            ($sr_svc and $sr_desc) or
            ($sr_exe and $sr_taxcom) or
            $puh_usage or
            (filesize < 2KB and $bat_chcp and $bat_start and $bat_del)
        )
}
