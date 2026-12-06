# PEAK hunt H1 - Managed phone triage for UltraMob (iOS MySupport / Android Smart Scan)

> Limits: based on Osservatorio Nessuno (2026-11-30) and The Hacker News (2026-12-05). The report gives no victim count (THN cites fewer than 5,000 App Store downloads via Sensor Tower). Package names, bundle IDs and labels can change per operator branding, and the authors warn that APK hashes are weak indicators. Commands were not run on real devices.

## Prepare

**Hypothesis.** A managed or BYOD phone in the fleet carries an UltraMob implant: on iOS, the App Store app "MySupport" (id6744459741, bundle `com.mkv.MobAssistance`, publisher MKV Srls, versions 1.0.2 to 1.1.7, removed by Apple 2026-10-07) plus a signed iCloud Shortcut fetched from `configios.supportassistances[.]com`; on Android, the `com.smart.scan.installer` dropper and the `com.smart.scan` implant (labels "Smart Support" or "Impostazioni") with the accessibility service `smart_support_accessibility_service` and Play Protect disabled.

**ATT&CK (Mobile).** T1660 (Phishing), T1453 (Abuse Accessibility Features), T1629 (Impair Defenses; Play Protect disablement), T1429 (Audio Capture), T1636.003 (Protected User Data: Contact List), T1430 (Location Tracking), T1517 (Access Notifications), T1646 (Exfiltration Over C2 Channel), T1404 (Exploitation for Privilege Escalation; bad_query sandbox escape in iOS v1.1.7).

**Data sources.** MDM / UEM app inventory export (Intune, Jamf, Workspace ONE), MDM OS-version report, `adb` on a handed-in Android device, iOS sysdiagnose or encrypted backup processed with MVT (Mobile Verification Toolkit), `../yara/ultramob_android_ios_triage.yar` on extracted content.

## Execute

1. MDM inventory: search managed app lists for bundle ID `com.mkv.MobAssistance` or app name "MySupport", and for Android packages `com.smart.scan` and `com.smart.scan.installer`. Export as CSV and filter:

```bash
# Author: Jarmi
# input: MDM "discovered apps" export (column names vary by product)
grep -iE 'com\.mkv\.MobAssistance|MySupport|com\.smart\.scan' mdm_discovered_apps.csv
# iOS devices in the bad_query exploitable range (26.0 to 26.6.1, plus 27.0 beta 4)
grep -E ',26\.[0-5][.,]|,26\.6,|,26\.6\.[01],|,27\.0 beta 4,' mdm_device_inventory.csv
```

2. Android device handed in (USB debugging enabled by the owner, with consent and chain-of-custody record):

```adb
adb shell pm list packages -f | grep -i "com.smart.scan"
adb shell dumpsys package com.smart.scan | grep -iE "versionName|versionCode|firstInstallTime|lastUpdateTime|installerPackageName"
adb shell settings get secure enabled_accessibility_services
adb shell settings get secure enabled_notification_listeners
adb shell settings get global package_verifier_user_consent
adb shell dumpsys deviceidle whitelist
adb shell pm list packages -d -3
```

A launcher-less `com.smart.scan` labelled "Impostazioni" (stage 3) is the key sign; the user may never have seen an icon. Pull the APK only for analysis on an isolated host:

```adb
adb shell pm path com.smart.scan
adb pull /data/app/<path_from_previous_command>/base.apk ./evidence/com.smart.scan.base.apk
```

3. iOS device: do not use the phone further. Take an encrypted local backup (and a sysdiagnose) and process with MVT; check the app list for `com.mkv.MobAssistance` and the Shortcuts database for a shortcut calling the `GetNearestTowerCell` intent:

```bash
# Author: Jarmi
idevicebackup2 backup --full ./evidence/ios_backup
mvt-ios decrypt-backup -p '<backup_password>' -d ./evidence/ios_backup_dec ./evidence/ios_backup
mvt-ios check-backup --output ./evidence/mvt_out ./evidence/ios_backup_dec
grep -ril 'com.mkv.MobAssistance\|GetNearestTowerCell\|supportassistances' ./evidence/mvt_out
```

4. Run the YARA rules over unpacked content only (raw APK/IPA are ZIP containers):

```bash
# Author: Jarmi
mkdir -p ./evidence/apk_unpacked && unzip -o ./evidence/com.smart.scan.base.apk -d ./evidence/apk_unpacked
yara -r ../yara/ultramob_android_ios_triage.yar ./evidence/apk_unpacked ./evidence/ios_backup_dec
sha256sum ./evidence/*.apk
```

## Act with Knowledge

**Expected benign results.** Unrelated apps called "Smart Scan" from other publishers (check package name and signing certificate; UltraMob samples are signed with a certificate subject O=DM, MD5 `469C282C8BCD6288D929EB0F053FADED`). Accessibility services from known assistive or password-manager apps.

**Escalation criteria.** Any `com.mkv.MobAssistance` install, any `com.smart.scan*` package with the O=DM certificate or the accessibility service `smart_support_accessibility_service`, or Play Protect disabled together with an unknown accessibility service: treat as targeted surveillance, move to H3 (preservation before remediation).

**Output.** Device list (owner role, OS version, app/package found, version, install time, evidence collected), feeding H3 scoping.
