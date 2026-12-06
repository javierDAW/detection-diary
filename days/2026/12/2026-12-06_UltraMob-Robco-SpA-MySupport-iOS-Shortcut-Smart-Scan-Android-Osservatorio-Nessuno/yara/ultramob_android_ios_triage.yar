/*
  Title: UltraMob commercial spyware (Robco SpA) - triage rules for Android (Smart Scan) and iOS (MySupport / UltraLib) content
  Author: Jarmi
  Date: 2026-12-06
  Reference: https://osservatorionessuno.org/blog/2026/11/ultramob-android-and-ios-spyware-framework/ (Osservatorio Nessuno, 2026-11-30)
  IMPORTANT: APK and IPA files are ZIP containers. Strings inside the compressed classes.dex, the AndroidManifest.xml (binary XML,
  UTF-16 string pool) or the Mach-O executable are NOT visible to YARA when scanning the raw .apk / .ipa. These rules are meant for
  unpacked or decompiled content (apktool / jadx output, unzipped dex, extracted Mach-O from a Payload/*.app folder, full-filesystem
  extractions) or memory dumps. Strings are taken only from the published report; no sample bytes were inspected.
  This is a triage rule: untested, no compilation was run. Confidence: medium (Android), medium (iOS). Note that each operator branding
  can change package labels and lure text, so lure-specific strings are kept out of the mandatory conditions.
*/

rule UltraMob_Android_SmartScan_Unpacked
{
    meta:
        author = "Jarmi"
        description = "UltraMob Android stages (com.smart.scan.installer dropper, com.smart.scan implant): package / class names, accessibility service name and WebSocket C2 command strings, on unpacked or decompiled content. Untested."
        date = "2026-12-06"
        reference = "https://osservatorionessuno.org/blog/2026/11/ultramob-android-and-ios-spyware-framework/"
        confidence = "medium"
        family = "UltraMob"
    strings:
        // package / class identifiers (dex uses L...; form, jadx output uses dotted form)
        $pkg_inst = "com.smart.scan.installer" ascii wide
        $cls_inst = "InstallerActivity" ascii wide
        $cls_check = "com/app/smart/scan/activity/ui/CheckActivity" ascii wide
        $cls_check_dot = "com.app.smart.scan.activity.ui.CheckActivity" ascii wide
        $cls_shot = "com.app.smart.scan.activity.ui.ScreenshotActivity" ascii wide
        $cls_ws = "com.app.smart.scan.service.WebSocket" ascii wide
        $cls_ws_slash = "com/app/smart/scan/service/WebSocket" ascii wide
        $acc = "smart_support_accessibility_service" ascii wide
        // embedded later stages in the dropper
        $asset_mid = "assets/middle.apk" ascii wide
        $asset_fin = "assets/final.apk" ascii wide
        // WebSocket C2 commands
        $cmd1 = "START_ENVIRONMENTAL" ascii wide
        $cmd2 = "INIT_CONNECTION" ascii wide
        $cmd3 = "NOTIFICATION_LISTENER" ascii wide
        $cmd4 = "BATTERY_OPTIMIZATION" ascii wide
        $cmd5 = "ACCESS_ALL_FILES" ascii wide
        $cmd6 = "UNKNOWN_SOURCES" ascii wide
        $cmd7 = "TAKE_SCREENSHOT" ascii wide
        $cmd8 = "START_TRANSFER" ascii wide
        // C2 host
        $c2 = "mobassistance.com" ascii wide
    condition:
        filesize < 30MB and
        (
            ($acc and ($cls_check or $cls_check_dot or $cls_shot or $cls_ws or $cls_ws_slash)) or
            ($pkg_inst and $cls_inst and ($asset_mid or $asset_fin)) or
            (($cls_ws or $cls_ws_slash or $c2) and $cmd1 and $cmd2 and ($cmd3 or $cmd4 or $cmd5 or $cmd6 or $cmd7 or $cmd8))
        )
}

rule UltraMob_iOS_MySupport_UltraLib_Extracted
{
    meta:
        author = "Jarmi"
        description = "UltraMob iOS implant (MySupport, bundle com.mkv.MobAssistance, UltraLib): bundle / app-group identifiers, manager class names, exfil JSON file names, hardcoded XOR key and bad_query sandbox-escape symbols, on an extracted Mach-O or filesystem dump. Untested."
        date = "2026-12-06"
        reference = "https://osservatorionessuno.org/blog/2026/11/ultramob-android-and-ios-spyware-framework/"
        confidence = "medium"
        family = "UltraMob"
    strings:
        $bundle = "com.mkv.MobAssistance" ascii wide
        $group = "group.com.mkv.MobAssistance.notif" ascii wide
        $lib = "UltraLib" ascii wide
        $start = "startOperations" ascii
        $xorkey = "k9F#3sLq@2R8!mXv7P$A5D" ascii
        // manager classes
        $m1 = "AmbientManager" ascii
        $m2 = "MinioManager" ascii
        $m3 = "FSExporter" ascii
        $m4 = "WAExporter" ascii
        $m5 = "WADatabaseReader" ascii
        $m6 = "PHLibReader" ascii
        // collection artefacts
        $j1 = "PhoneBookFiles.json" ascii wide
        $j2 = "LocationFile.json" ascii wide
        $j3 = "WhatsAppMessages.json" ascii wide
        $j4 = "WhatsAppChats.json" ascii wide
        $csv = "ultramob_cell-towers.csv" ascii wide
        $intent = "GetNearestTowerCell" ascii wide
        $bucket = "dm-service-bucket" ascii wide
        // public n-day "bad_query" sandbox escape (v1.1.7)
        $bq_lib = "/usr/lib/system/libsystem_containermanager.dylib" ascii
        $bq_s1 = "container_query_get_single_result" ascii
        $bq_s2 = "container_copy_sandbox_token" ascii
        $bq_s3 = "sandbox_extension_consume" ascii
        $bq_trav = "../../../../../../../../.." ascii
    condition:
        filesize < 60MB and
        (
            $xorkey or
            $group or
            ($bundle and ($lib or $start or $intent or $csv)) or
            ($lib and $start and ($m1 or $m2 or $m3 or $m4 or $m5 or $m6)) or
            (($m2 or $bucket) and ($j1 or $j2 or $j3 or $j4)) or
            ($bq_lib and $bq_s1 and $bq_s2 and $bq_s3 and $bq_trav and ($bundle or $lib or $m1 or $m2 or $m3))
        )
}
