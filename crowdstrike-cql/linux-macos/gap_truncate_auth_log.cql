// Description: File utility requests zero length for the active authentication log.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: This can destroy login history.
// Source: Unix process creation with host, full executable path and original arguments.
// Tuning: Check approved retention jobs and correlate file size changes.
// MITRE ATT&CK: T1685.006
// Enterprise visibility: Direct
// Related YARA-L rule: gap_truncate_auth_log

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)truncate$/i
| CommandLine=/\s-s\s*0\s/i
| CommandLine=/\/var\/log\/auth\.log(\s|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
