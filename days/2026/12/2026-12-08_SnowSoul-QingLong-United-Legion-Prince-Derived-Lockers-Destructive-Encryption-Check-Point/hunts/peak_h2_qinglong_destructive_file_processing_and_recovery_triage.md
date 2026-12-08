# PEAK hunt H2 - QingLong / SnowSoul destructive file processing (.tmp then delete, in-place + .meta, zero-length remnants) and recovery-preserving triage

> Limits: derived from Check Point (2026-12-03) and Threadlinqs TL-2026-7595. Check Point reports that QingLong v3 writes an encrypted replacement to a temporary .tmp file, validates only a file marker and a minimum size, then destroys the original (so a partial or corrupt replacement can pass); QingLong v4 (Kyber768) encrypts in place, then writes a separate .meta recovery sidecar, so an interruption between the two steps loses recovery data; some builds encrypt only selected regions, others every third byte; QingLong v3 has incomplete key cleanup, so key material may remain in memory during or shortly after encryption. No keyless decryptor exists and no keys have been recovered. Exact .tmp / .meta naming and the encryptor location are NOT published; the logic below is behavioural and medium-to-low confidence. Queries not run on real telemetry.

## Prepare

**Hypothesis.** If a QingLong or SnowSoul locker is running or has run, then a single process on the host produced, in minutes, a burst of renames to `.SnowSoul`, `.qinglong` or a random five-character suffix, and either (v3) pairs of .tmp creations followed by deletions of the originals, or (v4) in-place modifications followed by .meta creations, plus zero-length remnants with 3-5 character suffixes and SnowSoul.txt / qinglong.txt notes.

**ATT&CK.** T1486 (Data Encrypted for Impact), T1485 (Data Destruction), T1070.004 (File Deletion), T1491.001 (Internal Defacement - wallpaper change reported by 360 for some versions).

**Data sources.** Defender XDR `DeviceFileEvents` (`kql/k2_snowsoul_qinglong_destructive_file_processing_burst.kql`); Sysmon EID 11 / 23 / 26 (`sigma/02`, `sigma/03`, `sigma/04_qinglong_meta_sidecar_created_in_user_document_folders.yml`); NTFS $MFT and $UsnJrnl:$J from affected volumes; YARA rule 2 (PRIN v3 marker) for scoping processed files.

**Scope window.** The encryption window on each affected host plus 24 h before (staging) - typically minutes to hours.

## Execute

1. Run `kql/k2` with Score >= 5 over 7 days; pivot on `InitiatingProcessId` and `InitiatingProcessSHA256` and send any unknown hash to `kql/k1`.
2. On an affected host, BEFORE shutdown or reboot, acquire memory (QingLong v3 key cleanup is incomplete):

```powershell
# Author: Jarmi
# Run from removable media or a mapped IR share; write output off the affected volume
.\winpmem_mini_x64.exe "E:\ir\$($env:COMPUTERNAME)_mem.raw"
```

   If the locker process is still alive, also take a process dump of it (`procdump64.exe -ma <PID> E:\ir\locker.dmp`) before killing it.
3. Snapshot the file-system journals for the timeline:

```powershell
# Author: Jarmi
.\MFTECmd.exe -f "C:\$MFT" --csv E:\ir\mft
.\MFTECmd.exe -f "C:\$Extend\$UsnJrnl:$J" --csv E:\ir\usn
```

   In the USN CSV, filter for `.tmp` FileCreate followed by FileDelete of the sibling original, `.meta` FileCreate following DataOverwrite of a document, RenameNewName to `.SnowSoul` / `.qinglong` / five random characters, and zero-length entries with 3-5 character suffixes.
4. Inventory - do not delete - every .tmp, .meta and zero-length remnant next to encrypted files (they may hold the only recoverable copy or the per-file recovery data):

```powershell
# Author: Jarmi
Get-ChildItem -Path D:\Shares -Recurse -Force -File -ErrorAction SilentlyContinue |
  Where-Object { $_.Extension -in '.tmp','.meta','.SnowSoul','.qinglong' -or $_.Length -eq 0 } |
  Select-Object FullName, Length, CreationTimeUtc, LastWriteTimeUtc |
  Export-Csv E:\ir\leftovers.csv -NoTypeInformation
```

5. Scope processed files with YARA rule 2 (PRIN v3 marker) on a copy or read-only mount: `yara -r -p 8 -s snowsoul_qinglong_notes_prin_marker_and_published_hashes.yar E:\mounted_volume`. Treat matches as "probably processed by a Prince-lineage locker", not as attribution.
6. For files where v3 left both a .tmp and the original (interrupted run), compare sizes: a .tmp clearly smaller than the original may indicate a truncated replacement (analyst inference from the Check Point description, not a published test) that passed only the minimum-size check.

## Expected results

- Benign: backup, sync or build tools creating many .tmp files with matching deletions, but no renamed extensions, no notes and no .meta bursts in document folders.
- Malicious: one unsigned process producing .SnowSoul / .qinglong / five-character renames, .tmp-then-delete pairs or .meta sidecars across many folders, notes in each folder, possibly a wallpaper change.

## False positives

- Office, browsers and installers create and delete .tmp files constantly; the signal is the combination with renames and notes.
- Unity projects, media editors and sync clients write .meta files.

## Action on match

- Isolate, capture memory and locker process dump first, then contain. Do NOT reboot, do NOT run cleanup tools, do NOT delete .tmp / .meta / zero-length remnants, and do NOT let antivirus quarantine them.
- Image affected volumes before any recovery attempt; hand memory and leftovers to a reverse engineer or vendor for key-recovery assessment (no public decryptor exists).
- Treat files with failed or partial encryption as destroyed until proven otherwise; restore from offline backups.

## Knowledge

Bad cryptography engineering turns ransomware into a wiper: a locker that deletes the original after a weak integrity check, or that writes its recovery data after the destructive step, destroys files even if the victim pays. The same flaws are the defender's chance: interrupted runs leave originals or plaintext .tmp files, and sloppy key cleanup leaves keys in RAM. Triage order is therefore memory first, journals second, cleanup never.
