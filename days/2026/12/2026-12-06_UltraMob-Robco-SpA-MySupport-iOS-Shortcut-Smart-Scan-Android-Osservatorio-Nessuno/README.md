---
date: 2026-12-06
title: "UltraMob: Robco SpA commercial spyware for iOS and Android delivered through carrier-themed phishing and an iCloud Shortcut"
clusters: ["Robco SpA"]
cluster_country: "Italy"
techniques_enterprise: [T1566.002, T1105, T1660, T1437.001, T1453, T1629, T1517, T1429, T1430, T1636.003, T1513, T1409, T1404, T1646]
techniques_ics: []
platforms: [ios, android]
sectors: [telecom, healthcare, consumer, government]
category: mobile
---

# UltraMob: Robco SpA commercial spyware for iOS and Android delivered through carrier-themed phishing and an iCloud Shortcut

## TL;DR
Osservatorio Nessuno, an Italian digital-rights group, published on 2026-11-30 a technical report on UltraMob, a spyware framework for Android and iOS that it attributes to an Italian vendor, Robco SpA; The Hacker News summarised it on 2026-12-05. Android victims are lured by Italian phone-carrier lookalike pages into sideloading a three-stage APK; iOS victims get an App Store app ("MySupport", publisher MKV Srls) that is switched on by an iCloud Shortcut and a redeem code. The implant records the microphone, tracks location, copies contacts and photos and, on iOS 26.0 to 26.6.1, reads WhatsApp chats through the public `bad_query` sandbox-escape. The first sample reached a sandbox on 2026-01-12 and Apple removed the app on 2026-10-07, so exposure was roughly six months; no victim count is published (THN cites under 5,000 downloads). It matters today because it is a commercial vendor using a store app plus a Shortcut as a delivery trick, and the whole network side is detectable with a handful of domains.

## Attribution and confidence
- **Cluster:** Robco SpA (Italy). Publisher identity on the App Store: MKV Srls, described as a decoy. Makrovision Srl is linked through a shared administrator and may be the origin of the code.
- **Vendor / date:** Osservatorio Nessuno, 2026-11-30 (primary); The Hacker News, 2026-12-05 (secondary). 404 Media reported Apple's removal statement per THN.
- **Confidence:** medium-high. Infrastructure, code strings (`UltraLib`, `UltraDatabase`, bucket prefix `DM`) and company registry links agree, but the report is the single technical source and no customer or target is named. Treat "Robco SpA" as the researchers' attribution, not a court finding.

| Overlap | Evidence | Weight |
|---|---|---|
| Shared backend | Same MinIO server and bucket `dm-service-bucket` on Android and iOS | High |
| Shared naming | `DM` prefix in bucket and Firebase project; `UltraLib` (iOS), `UltraDatabase` (Android) | High |
| Vendor hosts | `robcospa[.]com` hosts a test environment on the same server as the phishing pages | High |
| Corporate | MKV Srls and Robco SpA share an administrator with Makrovision Srl | Medium |

**Genealogy with repo cases:** first Italian commercial-spyware vendor in the repo. Related mobile cases are listed in `byPlatform/` (Android and iOS); no direct infrastructure overlap with them was found.

## Kill chain — summary table
| Stage | MITRE | Detail |
|---|---|---|
| 1 Lure | T1566.002, T1660 | Italian carrier pages (Very Mobile, TIM, Vodafone, WindTre, Lyca, Kena), a Rizzoli records page, a Lotto Italia gift-card page |
| 2 Android dropper | T1437.001, T1105 | `SupportoVery.apk`, package `com.smart.scan.installer`, embeds two more APKs |
| 3 Android permission checker | T1453, T1629 | Fake "Verify SIM activation"; Accessibility clicks grant permissions, disable Play Protect |
| 4 Android silent agent | T1429, T1430, T1513, T1636.003, T1517 | No launcher icon, WebSocket C2, mic, camera, screenshots, chats |
| 5 iOS app + Shortcut | T1660 | MySupport app activated by an iCloud Shortcut from the `configios` subdomain |
| 6 iOS activation | T1409 | Redeem code, XOR key, `deviceID` in Keychain, `UltraLib.startOperations` |
| 7 Collection / escape | T1429, T1404 | Mic, location, contacts, photos, WhatsApp via `bad_query` (v1.1.7) |
| 8 Exfiltration | T1646 | MinIO upload to `support.mobassistance[.]com:32004` |

![UltraMob kill chain](./kill_chain.svg)

The left lane is the victim device (Android stages 1 to 4, iOS stages 5 to 7); the right lane is the operator (vendor, hosting, HTTPS C2, WebSocket, MinIO, cleanup). Red boxes mark the silent agent, the WhatsApp collection, the C2 API and the exfiltration. Detection anchors are DNS and SNI for the three domain families, the Aruba IP, TCP 32004 and the package or bundle names.

## Stage-by-stage detail

### 1. Lure (T1566.002, T1660)
Phishing sites clone the support pages of Very Mobile, TIM, Vodafone, WindTre, Lyca Mobile and Kena Mobile under subdomains of `supportassistances[.]com`, with "Download Smart Scan" and "Install Smart Scan" buttons. An `ior` subdomain imitates the Istituto Ortopedico Rizzoli medical-records page with a GDPR consent pretext, and `lotto` imitates Lotto Italia with gift-card games. Some pages tell visitors to disable Google Play Protect. Pages are Italian only, so targeting is Italy.

### 2. Android stage 1: dropper (T1437.001, T1105)
```text
SupportoVery.apk  com.smart.scan.installer v1.0
sha256 1a10ae63ec23165a7b7cf81247a0263c63fe2dd169d028b5c0e403de84b0e024
assets: middle.apk, final.apk   permissions: UPDATE_PACKAGES_WITHOUT_USER_ACTION, ENFORCE_UPDATE_OWNERSHIP
```
It uses the Ackpine installer library and shows an "install the verification app" button (Italian text). Installing stage 2 through a session installer avoids Android's Restricted Settings for Accessibility.

### 3. Android stage 2: permission checker (T1453, T1629, T1517)
`com.smart.scan` 2.9.1 (versionCode 58), launcher label "Smart Support", activity `com.app.smart.scan.activity.ui.CheckActivity`. A fake SIM-activation screen asks for Accessibility; the service then taps through runtime permissions, notification access, unknown sources, battery exemptions, all-files access and the Play Protect setting. Overlays hide the clicks and alarm, media and notification volumes go to zero. It then tells the dropper to upgrade the package to stage 3.

### 4. Android stage 3: silent agent (T1429, T1430, T1513, T1636.003)
Same package, version `2.9.1-final`, label "Impostazioni" (Settings), no LAUNCHER activity. Commands: `INIT_CONNECTION`, `START_ENVIRONMENTAL`, `SET_SETTING`, `TAKE_PHOTO`, `TAKE_SCREENSHOT`, `SEND_FILE`, `START_TRANSFER`, `UNINSTALL`. Accessibility also records opened apps, browser history (Chrome, Samsung, Huawei, Firefox), Gmail notifications and WhatsApp, Telegram and Messenger messages. Overlays block uninstall and permission revocation; only the back arrow stays tappable.

### 5. iOS: MySupport app and Shortcut
```text
App Store name MySupport  id6744459741  bundle com.mkv.MobAssistance  publisher MKV Srls
versions 1.0.2 (2026-04-02) to 1.1.7 (2026-09-30)   removed by Apple 2026-10-07
```
The app is presented as a cell-tower reachability tester. A signed iCloud Shortcut downloaded from the `configios` subdomain runs the `GetNearestTowerCell` intent; with input `5G` it returns a Base64 C2 URL and an RSA-encrypted `deviceID`.

### 6. iOS activation (T1409)
By default `deviceID` is empty, the C2 answers `false` and the Shortcut stops. An operator-supplied redeem code is posted to `/v1/redeem/<redeemCode>`; the returned `activationCode` is XORed with a hardcoded key and stored in the Keychain as `deviceID`. On the next run `UltraLib.startOperations` opens the C2 channels and the APNs token is sent, XOR-encrypted, in header `curPack`. The report suggests codes are handed to chosen targets, so installation alone does not mean infection.

### 7. iOS collection and `bad_query` (T1429, T1404)
`UltraLib` managers record the microphone (also while locked, kept alive by a looping silent MP3), log location, dump contacts to `PhoneBookFiles.json`, list photos in `Resources.json` and build `archive.zip`. "Audio test" and "deduplicate contacts / pictures" features obtain the permissions. Version 1.1.7 adds WhatsApp reading (`ChatStorage.sqlite` to `WhatsAppChats.json`, `WhatsAppMessages.json`, `WhatsAppFiles.json`) using the public `bad_query` PoC, which the report says works only on iOS 26.0 to 26.6.1 and 27.0 beta 4; Apple has fixed it. The sacrificial app group is `group.com.mkv.MobAssistance.notif`.

### 8. C2 and exfiltration (T1646)
```text
https://support-connect.mobassistance[.]com/v1/checkUpdate
https://support-connect.mobassistance[.]com/v1/redeem/<redeemCode>
wss://support.mobassistance[.]com/socket-connection
support.mobassistance[.]com:32004   bucket dm-service-bucket   (MinIO, S3-compatible)
```
Stage 4 (`emptyApp.apk`, versionCode 9999) is the hard-uninstall target: data is cleared, then the package is replaced by an empty app signed with the same key.

## RE notes
| Component | SHA256 | Lang | Packer | Notes |
|---|---|---|---|---|
| Dropper `com.smart.scan.installer` | 1a10ae63ec23165a7b7cf81247a0263c63fe2dd169d028b5c0e403de84b0e024 | Android (Java/Kotlin) | none reported | Ackpine installer; embeds stage 2 and 3 |
| Stage 2 `com.smart.scan` 2.9.1 | 7beefe82b81faa4baba0aae735fe5e5a4ceb7190975d2776be710e84c55367ae | Android | none reported | Not in the source IOC list; taken from the report body |
| Stage 3 `2.9.1-final` | 6ccc01957469c36c64f0cf4d2b4667399fb6d85be95ed9ae04c694fcb1a4bae5 | Android | none reported | Silent agent |
| Stage 4 `emptyApp.apk` | 11dcb13f9a8a7dcc9821cf4a4bf823e23f614434fdb8ff12113b54b6111f7c39 | Android | none | The source IOC list links this hash to `middle.apk`; verify before use |
| iOS `UltraLib` | not published | native iOS | none reported | Hardcoded XOR key and bundled MinIO credentials in the app |

Operator branding is a resource pack chosen by a `provider` value in `strings.xml` (Italian, English, French, Arabic), so every operator build has a different hash. Signing certificate: subject `O=DM`, MD5 `469C282C8BCD6288D929EB0F053FADED`. Hash values were taken through a text extraction of the report; confirm them against the report before blocking.

## Detection strategy

### Telemetry that matters
- DNS, proxy and firewall logs for the three domain families, the IP and TCP 32004.
- Defender XDR: `DeviceNetworkEvents`, `DeviceFileEvents` (APKs pulled to workstations), `EmailUrlInfo`, `UrlClickEvents`.
- MDM inventory: iOS app list (bundle IDs), Shortcuts, iOS version; Android package list and enabled accessibility services.
- Forensic extraction (iOS backup with MVT, Android `adb`) for suspected devices.

### Detection coverage
| Engine | File | Logic |
|---|---|---|
| Sigma | [01](./sigma/01_ultramob_dns_query_phishing_c2_and_vendor_domains.yml) | DNS queries to the three domain families and the Firebase bucket |
| Sigma | [02](./sigma/02_ultramob_c2_api_paths_websocket_and_minio_port_proxy.yml) | Proxy requests to C2 paths, WebSocket or port 32004 on `mobassistance.com` |
| Sigma | [03](./sigma/03_ultramob_connection_to_aruba_infrastructure_ip.yml) | Firewall connections to 80.211.135.203 |
| KQL | [k1](./kql/k1_ultramob_network_sweep_domains_ip_minio_port.kql) | Network sweep over endpoint and firewall data |
| KQL | [k2](./kql/k2_ultramob_carrier_lure_email_urls_and_clicks.kql) | Lure URLs in mail and user clicks |
| KQL | [k3](./kql/k3_ultramob_apk_hash_and_name_sweep_on_workstations.kql) | APK hashes and names on workstations |
| YARA | [rules](./yara/ultramob_android_ios_triage.yar) | Two triage rules for unpacked Android content and extracted iOS binaries; not compiled |
| Suricata | [rules](./suricata/ultramob_network_iocs.rules) | sids 902720001-902720006: DNS, SNI, IP, plain-HTTP path |

### Threat hunting hypotheses
- **H1:** a managed phone carries `com.mkv.MobAssistance`, `com.smart.scan` or an unexpected accessibility service. [peak_h1](./hunts/peak_h1_managed_phone_triage_ios_android.md)
- **H2:** a device or user reached the UltraMob domains, IP or port 32004, or clicked a carrier lure. [peak_h2](./hunts/peak_h2_network_telemetry_domains_ip_and_carrier_lures.md)
- **H3:** high-risk users need scoping and evidence preservation before any wipe. [peak_h3](./hunts/peak_h3_high_risk_user_scoping_and_evidence_preservation.md)

## Incident response playbook

### First 60 minutes (triage)
1. Do not wipe or reset the phone; keep it powered and isolated from mobile networks if possible.
2. Record model, OS version (iOS 26.0 to 26.6.1 is in the escape range), installed apps and Shortcuts.
3. Run the H2 network sweep to see who else touched the domains or the IP.
4. Block the domains and the IP at DNS and proxy.
5. Reset passwords and sessions for accounts used on the phone, from a clean device.
6. Take a full backup or an `adb` acquisition before removal.

### Artifacts to collect
| Artifact | Path | Tool | Why |
|---|---|---|---|
| iOS backup | encrypted local backup | MVT, iMazing | Installed apps, Shortcuts, network usage |
| iOS app list | MDM inventory | MDM console | `com.mkv.MobAssistance` |
| Android packages | `adb shell pm list packages` | adb | `com.smart.scan*` |
| Accessibility services | `adb shell settings get secure enabled_accessibility_services` | adb | `smart_support_accessibility_service` |
| Proxy / DNS logs | SIEM | KQL, Sigma | Domain and IP contacts |

### IR queries and commands
```bash
# Author: Jarmi
adb shell pm list packages | grep -E 'com.smart.scan'
adb shell settings get secure enabled_accessibility_services
adb shell dumpsys package com.smart.scan | grep -E 'versionName|signatures|firstInstallTime'
```
```kql
// Author: Jarmi
DeviceNetworkEvents
| where Timestamp > ago(180d)
| where RemoteUrl has_any ("mobassistance.com", "supportassistances.com", "robcospa.com") or RemoteIP == "80.211.135.203"
| project Timestamp, DeviceName, RemoteUrl, RemoteIP, RemotePort, InitiatingProcessFileName
```

### Containment, eradication, recovery
Exit criteria: no contact with the infrastructure for 14 days after removal, device re-provisioned from a clean image, accounts rotated. Do not rely on uninstalling alone (overlays block it; the hard uninstall leaves a signed empty app) and do not wipe before acquisition. On iOS update to a fixed release; consider Lockdown Mode for high-risk users.

### Recovery validation
Confirm the package and app are gone, the accessibility service list is clean, Play Protect is on, and no DNS or proxy hit appears for the three domains.

## IOCs
| Type | Value | Context | Confidence | Source |
|---|---|---|---|---|
| ipv4 | 80.211.135.203 | Aruba host for phishing, Shortcut endpoint, test environment | high | Osservatorio Nessuno |
| domain | supportassistances[.]com | Phishing and Shortcut subdomains | high | Osservatorio Nessuno |
| domain | mobassistance[.]com | C2 subdomains | high | Osservatorio Nessuno |
| domain | robcospa[.]com | Vendor infrastructure | medium | Osservatorio Nessuno |
| url | wss://support.mobassistance[.]com/socket-connection | WebSocket C2 | high | Osservatorio Nessuno |
| string | support.mobassistance[.]com:32004 | MinIO exfiltration, bucket dm-service-bucket | high | Osservatorio Nessuno |
| sha256 | 1a10ae63ec23165a7b7cf81247a0263c63fe2dd169d028b5c0e403de84b0e024 | Stage 1 dropper | high | Osservatorio Nessuno |
| sha256 | 6ccc01957469c36c64f0cf4d2b4667399fb6d85be95ed9ae04c694fcb1a4bae5 | Stage 3 silent agent | high | Osservatorio Nessuno |
| sha256 | 7beefe82b81faa4baba0aae735fe5e5a4ceb7190975d2776be710e84c55367ae | Stage 2 | medium | Osservatorio Nessuno |
| sha256 | 11dcb13f9a8a7dcc9821cf4a4bf823e23f614434fdb8ff12113b54b6111f7c39 | Stage 4 cleanup; mapping inconsistent in source | medium | Osservatorio Nessuno |
| string | com.smart.scan / com.smart.scan.installer | Android package names | high | Osservatorio Nessuno |
| string | com.mkv.MobAssistance | iOS bundle ID | high | Osservatorio Nessuno |
| string | smart_support_accessibility_service | Accessibility service name | high | Osservatorio Nessuno |
| string | O=DM, md5 469C282C8BCD6288D929EB0F053FADED | Signing certificate | medium | Osservatorio Nessuno |

No CVE is named in the case (the `bad_query` escape is described as a public n-day without an identifier in the sources read), so there is no `kev.md`. Indicators date from a report published 2026-11-30; re-validate before treating any of them as live.

## Secondary findings
- **Device-code phishing against Entra ID:** BleepingComputer reports an ongoing campaign that registered over 400 rogue Windows devices across 305 organisations (headline-level reading only; source report not opened).
- **Veeam Service Provider Console:** The Hacker News (2026-12-05) cites the Canadian Centre for Cyber Security on active exploitation of two patched flaws, alongside OpenEMR attacks.
- **FBI on autonomous AI frameworks:** THN (2026-12-05) reports an FBI warning about attacks driven by autonomous AI tooling such as ARTEX, running since at least October.

## Pedagogical anchors
- A store app can be harmless until a second, out-of-band step (a Shortcut and a redeem code) activates it, so app review alone cannot catch it.
- Accessibility is the Android master key: inventory enabled accessibility services as you inventory admin accounts.
- Per-operator rebranding makes hashes weak; infrastructure and behaviour survive rebranding.
- Public n-day sandbox escapes only work on devices that are behind on updates; patch level is a spyware control.
- Evidence first: removing the implant before acquisition destroys the case.

## What's in this folder
| File | Purpose | Link |
|---|---|---|
| README.md | This analysis. | [README.md](./README.md) |
| kill_chain.svg | Two-lane kill chain diagram. | [kill_chain.svg](./kill_chain.svg) |
| sigma/ | Three Sigma rules for DNS, proxy and firewall data. | [sigma](./sigma/) |
| kql/ | Three KQL hunts. | [kql](./kql/) |
| yara/ | Two triage YARA rules. | [yara](./yara/) |
| suricata/ | Six Suricata rules. | [suricata](./suricata/) |
| hunts/ | Three PEAK hunts. | [hunts](./hunts/) |
| iocs.csv | Full indicator list. | [iocs.csv](./iocs.csv) |

## Sources
- [UltraMob: Android and iOS spyware framework (Osservatorio Nessuno, 2026-11-30)](https://osservatorionessuno.org/blog/2026/11/ultramob-android-and-ios-spyware-framework/)
- [Commercial iPhone Spyware UltraMob Went Undetected on Apple's App Store for Six Months (The Hacker News, 2026-12-05)](https://thehackernews.com/2026/12/commercial-iphone-spyware-ultramob-went.html)
- [Hackers Exploit 10 Veeam and OpenEMR Vulnerabilities in Active Cyberattacks (The Hacker News, 2026-12-05)](https://thehackernews.com/2026/12/hackers-exploit-10-veeam-and-openemr.html)
- [FBI Warns Hackers Are Using Autonomous AI to Attack Government and Critical Infrastructure (The Hacker News, 2026-12-05)](https://thehackernews.com/2026/12/fbi-warns-hackers-are-using-autonomous.html)
- [BleepingComputer home page (device-code phishing headline, read 2026-12-06)](https://www.bleepingcomputer.com/)
