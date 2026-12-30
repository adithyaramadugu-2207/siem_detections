// Description: Detects non-SYSTEM file/symlink activity in Windows Defender paths correlated with SYSTEM shell execution (CVE-2026-33825, CVE-2026-41091).
// CVE: CVE-2026-33825, CVE-2026-41091
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-33825
// MITRE ATT&CK: T1068, T1562
// Severity: CRITICAL

(#event_simpleName=/^(FileWritten|NewExecutableWritten|NewScriptWritten)$/i
  TargetFileName=/\\ProgramData\\Microsoft\\Windows Defender\\/i
  UserName!=/SYSTEM/i
  ContextBaseFileName!=/^(MsMpEng|MpCmdRun|TrustedInstaller|TiWorker)\.exe$/i)
OR
(#event_simpleName=ProcessRollup2
  UserName=/SYSTEM/i
  ImageFileName=/(^|\\)(cmd|powershell|pwsh|rundll32)\.exe$/i)
| bucket(span=5m)
| groupBy([_bucket, cid, aid, ComputerName], function=[count(TargetFileName, as=file_hits), count(ImageFileName, as=sys_hits), collect([TargetFileName, ContextBaseFileName, ImageFileName, CommandLine, UserName])])
| file_hits >= 1 AND sys_hits >= 1
