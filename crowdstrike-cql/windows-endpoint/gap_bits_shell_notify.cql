// Description: BITS job notification configured to launch PowerShell.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A queued job can launch a shell independently of the original caller.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Validate software distribution jobs by owner and job ID.
// MITRE ATT&CK: T1197
// Enterprise visibility: Direct
// Related YARA-L rule: gap_bits_shell_notify

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)bitsadmin\.exe$/i
| CommandLine=/\/setnotifycmdline/i
| CommandLine=/\bpowershell\.exe\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
