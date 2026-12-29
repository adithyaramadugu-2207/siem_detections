// Description: Search utility looks for password references in Bash history.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1552.003
// Technique scope: Shell History (Direct)
// Rule name: Search utility looks for password references in Bash history
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: search_utility_looks_for_password_references_in_bash_history
// Severity: MEDIUM
// Rationale: Historical command arguments can contain credentials.
// Source: Unix process creation with host, full executable path and original arguments.
// Tuning: Identify approved secret scanning. Protect the matching output.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)grep$/i
| CommandLine=/password/i
| CommandLine=/\.bash_history/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
