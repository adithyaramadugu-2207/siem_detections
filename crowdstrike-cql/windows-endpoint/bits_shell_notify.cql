// Description: BITS job notification configured to launch PowerShell.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1197
// Technique scope: BITS Jobs (Direct)
// Rule name: BITS job notification configured to launch PowerShell
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: bits_job_notification_configured_to_launch_powershell
// Severity: HIGH
// Rationale: A queued job can launch a shell independently of the original caller.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Validate software distribution jobs by owner and job ID.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)bitsadmin\.exe$/i
| CommandLine=/\/setnotifycmdline/i
| CommandLine=/\bpowershell\.exe\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
