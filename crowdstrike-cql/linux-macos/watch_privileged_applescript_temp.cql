// Description: AppleScript requests administrator privileges for a shell action referencing a temporary path.
// CVE: No specific CVE mapped
// Rule name: AppleScript requests administrator privileges for a shell action referencing a temporary path
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: applescript_requests_administrator_privileges_for_a_shell_action_referencing_a_temporary_path
// Severity: HIGH
// Rationale: An interactive elevation request can run staged content with administrative rights.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Validate installers and determine whether the prompt was accepted.
// MITRE ATT&CK: T1548.004
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)osascript$/i
| CommandLine=/do\s+shell\s+script/i
| CommandLine=/with\s+administrator\s+privileges/i
| CommandLine=/\/tmp\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
