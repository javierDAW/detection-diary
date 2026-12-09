/*
  Title: Device-code phishing rogue Entra device registrations (Huntress, 2026-12-03) - ROADtools registration artefacts and campaign device names
  Author: Jarmi
  Date: 2026-12-09
  Reference: https://www.huntress.com/blog/device-code-phishing-m365-registrations
  Scope: No malware sample is published for this case. The intrusion is identity-plane only: an automated Python script redeems
  Microsoft Authentication Broker tokens and registers a device with ROADtools defaults on attacker infrastructure.
  Rule 1 is a HEURISTIC for scripts, configs or captured traffic (proxy logs, HAR files) that contain the ROADtools registration
  user agent "Dsreg/10.0 (Windows 10.0.19041.928)" published by Huntress. It also matches a legitimate ROADtools install, so
  treat hits as "ROADtools-derived registration tooling present", not as proof of the campaign. Low confidence.
  Rule 2 scans EXPORTED log data (Entra audit log JSON/CSV exports, SIEM extracts, triage bundles) for the campaign device names
  Huntress published: the MH- + 16 hex pattern, the top five MH- names seen across most organizations, and GraphSpy-Device
  (Operation C, low confidence). Medium confidence for the literal MH- names.
*/

rule Device_Code_Phish_ROADtools_Dsreg_Registration_Artifact
{
    meta:
        author = "Jarmi"
        description = "HEURISTIC: text file, script or captured traffic containing the ROADtools device registration user agent Dsreg/10.0 (Windows 10.0.19041.928) published by Huntress for the November 2026 device-code phishing rogue device registrations. Also matches legitimate ROADtools installs."
        date = "2026-12-09"
        reference = "https://www.huntress.com/blog/device-code-phishing-m365-registrations"
        confidence = "low"
        family = "ROADtools device registration (device-code phishing campaign)"
    strings:
        $ua_full = "Dsreg/10.0 (Windows 10.0.19041.928)" ascii wide
        $ua_prefix = "Dsreg/10.0 (Windows " ascii wide
        $build = "10.0.19041.928" ascii wide
        $py_ua = "python-requests/2.32.5" ascii wide
    condition:
        filesize < 20MB and
        uint16(0) != 0x5A4D and
        ($ua_full or ($ua_prefix and $build) or ($build and $py_ua))
}

rule Device_Code_Phish_Campaign_Device_Names_In_Log_Export
{
    meta:
        author = "Jarmi"
        description = "Exported Entra ID audit or device inventory data containing rogue device names published by Huntress for the November 2026 device-code phishing campaign (MH- + 16 hex, GraphSpy-Device)."
        date = "2026-12-09"
        reference = "https://www.huntress.com/blog/device-code-phishing-m365-registrations"
        confidence = "medium"
        family = "Device-code phishing rogue device registration"
    strings:
        $n1 = "MH-51FB898341CEA47A" ascii wide
        $n2 = "MH-AD72DAD766A59028" ascii wide
        $n3 = "MH-4AE06D5094ABCAD7" ascii wide
        $n4 = "MH-F80EA97CA5FB3E90" ascii wide
        $n5 = "MH-8588A5E037F15197" ascii wide
        $re_mh = /MH-[0-9A-F]{16}[^0-9A-Za-z]/ ascii
        $graphspy = "GraphSpy-Device" ascii wide
        $build = "10.0.19041.928" ascii wide
    condition:
        filesize < 200MB and
        uint16(0) != 0x5A4D and
        ($n1 or $n2 or $n3 or $n4 or $n5 or ($re_mh and $build) or $graphspy)
}
