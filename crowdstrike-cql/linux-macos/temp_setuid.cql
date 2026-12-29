// Description: Chmod requests a set-user-ID bit on a temporary file.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1222.002
// Technique scope: Linux and Mac Permissions (Direct)
// Rule name: Chmod requests a set-user-ID bit on a temporary file
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: chmod_requests_a_set_user_id_bit_on_a_temporary_file
// Severity: HIGH
// Rationale: Execution may inherit file owner privileges.
// Source: Linux process creation with host, target image and arguments.
// Tuning: Verify ownership, mount options and authorized testing.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)chmod$/i
| CommandLine=/\s+u\+s\s+/i
| CommandLine=/\/tmp\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
