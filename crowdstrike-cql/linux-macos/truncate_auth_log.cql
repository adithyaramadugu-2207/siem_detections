// Description: File utility requests zero length for the active authentication log.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1685.006
// Technique scope: Clear Linux or Mac System Logs (Direct)
// Rule name: File utility requests zero length for the active authentication log
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: file_utility_requests_zero_length_for_the_active_authentication_log
// Severity: HIGH
// Rationale: This can destroy login history.
// Source: Unix process creation with host, full executable path and original arguments.
// Tuning: Check approved retention jobs and correlate file size changes.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)truncate$/i
| CommandLine=/\s-s\s*0\s/i
| CommandLine=/\/var\/log\/auth\.log(\s|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
