# PEAK hunt H3 - High-risk user scoping and evidence preservation for UltraMob

> Limits: Osservatorio Nessuno (2026-11-30) does not publish a victim list or confirmed target profile; the Italian-only lures and the "Pro" redeem-code activation step suggest targeted, operator-guided delivery. Targeting of journalists, lawyers or executives is a defensive scoping assumption, not a finding of the report. Commands were not run on real devices.

## Prepare

**Hypothesis.** Individuals in roles attractive to commercial-spyware customers (journalists, lawyers, executives, staff handling investigations or sensitive negotiations, especially those with Italian phone numbers or Italian carriers) were socially engineered into installing "MySupport" and running the iCloud Shortcut with a redeem code, or into sideloading "Smart Scan" after disabling Google Play Protect.

**ATT&CK (Mobile).** T1660 (Phishing), T1429 (Audio Capture), T1636.003 (Protected User Data: Contact List), T1409 (Stored Application Data; WhatsApp ChatStorage.sqlite in iOS v1.1.7), T1513 (Screen Capture), T1646 (Exfiltration Over C2 Channel).

**Data sources.** HR / role list for high-risk roles, MDM inventory and OS versions, H1 and H2 outputs, user interviews (unsolicited "carrier support" or "SIM activation" contacts, requests to read out or enter a code, requests to disable Play Protect or grant Accessibility), Apple threat notifications received by staff.

## Execute

1. Build the high-risk cohort and intersect with H1 (app inventory) and H2 (network hits). Prioritise iOS devices on 26.0 to 26.6.1 (bad_query sandbox escape range for MySupport v1.1.7) and Android devices with sideloading allowed.
2. Interview cohort members with a short script: did anyone contact them about SIM verification, network coverage tests, a medical-records portal or a Lotto prize; did they install "MySupport" or "Smart Scan", add a Shortcut, or receive a "Pro" code.
3. For any positive device, PRESERVE BEFORE REMEDIATION. Do not wipe, factory-reset, uninstall the app or update the OS before acquisition: the implant, the Shortcut and Keychain-stored activation data are the evidence.

```bash
# Author: Jarmi
# iOS: encrypted full backup + sysdiagnose, then hash everything
idevicebackup2 backup --full ./case_ultramob/<device_id>/backup
sha256sum -b ./case_ultramob/<device_id>/backup/*/* > ./case_ultramob/<device_id>/backup_sha256.txt
mvt-ios check-backup --output ./case_ultramob/<device_id>/mvt ./case_ultramob/<device_id>/backup_dec
```

```adb
adb shell getprop ro.build.fingerprint
adb shell dumpsys package com.smart.scan
adb bugreport ./case_ultramob/<device_id>/bugreport.zip
```

4. Assess exposure per device: microphone (AmbientManager records even when locked), contacts, location, notifications (including Gmail), photos and files (archive.zip), WhatsApp / Telegram / Messenger content, browsing history on Android. Treat every contact of the victim as potentially exposed.
5. After acquisition and with legal sign-off: remove the app / packages, delete the Shortcut, update iOS to the latest release (Apple patched the bad_query issue), re-enable Play Protect, revoke and rotate account sessions used on the device (Apple ID, Google, WhatsApp linked devices, mail), and offer Apple Lockdown Mode to the cohort.

## Act with Knowledge

**Expected benign results.** Cohort members with no matching app, no network hits and no suspicious contact; legitimate carrier support interactions through official channels.

**Escalation criteria.** Any confirmed implant on a high-risk user: legal / privacy counsel, notification obligations, consider reporting to the national CSIRT (ACN CSIRT Italia for Italian victims) and to civil-society forensic helplines when the user consents.

**Output.** Case file per device (acquisition hashes, MVT output, timeline, data categories exposed, remediation done), and a cohort-wide hardening record (OS version compliance, Lockdown Mode adoption, sideloading disabled by MDM policy).
