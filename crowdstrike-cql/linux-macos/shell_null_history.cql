// Description: Environment utility starts interactive Bash with history directed to the null device.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1690
// Technique scope: Prevent Command History Logging (Direct)
// Rule name: Environment utility starts interactive Bash with history directed to the null device
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: environment_utility_starts_interactive_bash_with_history_directed_to_the_null_device
// Severity: MEDIUM
// Rationale: Interactive commands may leave no persistent shell history.
// Source: Unix process creation with host, full executable path and original arguments.
// Tuning: Exclude ephemeral lab shells and documented privacy controls.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)env$/i
| CommandLine=/HISTFILE=\/dev\/null/i
| CommandLine=/(\s|\/)bash\s/i
| CommandLine=/\s-i(\s|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
