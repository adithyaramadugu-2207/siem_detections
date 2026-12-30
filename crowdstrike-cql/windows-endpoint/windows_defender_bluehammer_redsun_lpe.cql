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
  UserName=* UserName!=/SYSTEM/i
  ContextBaseFileName!=/^(MsMpEng|MpCmdRun|TrustedInstaller|TiWorker)\.exe$/i)
OR
(#event_simpleName=ProcessRollup2
  UserName=/SYSTEM/i
  ImageFileName=/(^|\\)(cmd|powershell|pwsh|rundll32)\.exe$/i)
// Run over a rolling 5m search interval. Group on the sensor and customer, even if the hostname changes.
| isShell := if(#event_simpleName == "ProcessRollup2", then=1, else=0)
| groupBy([cid, aid], function=[
    sum(isShell, as=sys_hits),
    collect([ComputerName, TargetFileName, ContextBaseFileName, ImageFileName, CommandLine, UserName]),
    count(as=hits)])
| sys_hits >= 1
| test(hits > sys_hits)
