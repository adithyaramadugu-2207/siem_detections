// Description: Shred requests removal of files under the system log directory.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1070.004
// Technique scope: File Deletion (Direct)
// Rule name: Shred requests removal of files under the system log directory
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: shred_requests_removal_of_files_under_the_system_log_directory
// Severity: HIGH
// Rationale: Destructive log cleanup can erase incident evidence.
// Source: Linux process creation with host, target image and arguments.
// Tuning: Verify retention policy and the list of files actually removed.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)shred$/i
| CommandLine=/\s+-u\s+/i
| CommandLine=/\/var\/log\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
