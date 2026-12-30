// Description: Non-SYSTEM file activity under Windows Defender and a SYSTEM shell or loader on one host.
// CVE: CVE-2026-33825, CVE-2026-41091
// MITRE ATT&CK: T1068
// Technique scope: Exploitation for Privilege Escalation (Partial)
// Enterprise visibility: Partial
// Rule name: Non-SYSTEM file activity under Windows Defender and a SYSTEM shell or loader on one host
// Prerequisites: crowdstrike-cql | Windows file creation, rename, modification or deletion and process launches with account identity, image and host
// Related YARA-L rule: windows_defender_bluehammer_redsun_lpe
// Severity: CRITICAL
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-33825
// False positives: Verify updater identity and the process tree. Routine maintenance can start privileged scripts during file changes.

// Correlation required: one non-SYSTEM Defender write and one SYSTEM shell or loader on the same endpoint within 5m (either order).
(#event_simpleName=/^(FileWritten|NewExecutableWritten|NewScriptWritten)$/i
  TargetFileName=/\\ProgramData\\Microsoft\\Windows Defender\\/i
  UserName=/.+/ UserName!=/(^|\\)(SYSTEM|S-1-5-18)$/i
  ContextBaseFileName!=/^(MsMpEng|MpCmdRun|TrustedInstaller|TiWorker)\.exe$/i)
OR
(#event_simpleName=ProcessRollup2
  UserName=/(^|\\)(SYSTEM|S-1-5-18)$/i
  ImageFileName=/(^|\\)(cmd|powershell|pwsh|rundll32)\.exe$/i)
// Bound input below the sort limit and overlap batches by five minutes.
| sort(@timestamp, order=asc, limit=max)
| groupBy([cid, aid], function=slidingTimeWindow([
    {#event_simpleName=ProcessRollup2 | count(as=sys_hits)},
    {#event_simpleName!=ProcessRollup2 | count(as=file_hits)},
    max(@timestamp, as=window_end)
], span=5m), limit=max)
| sys_hits >= 1
| file_hits >= 1
| table([window_end, cid, aid, sys_hits, file_hits])
