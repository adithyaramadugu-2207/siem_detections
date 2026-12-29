// Description: Search utility looks for password references in a numbered process environment.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1003.007
// Technique scope: Proc Filesystem (Partial)
// Rule name: Search utility looks for password references in a numbered process environment
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: search_utility_looks_for_password_references_in_a_numbered_process_environment
// Severity: HIGH
// Rationale: Process environment data may expose application credentials.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Review authorized diagnostics and compare process owners. Keep search results private.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)grep$/i
| CommandLine=/\/proc\/[0-9]+\/environ\b/i
| CommandLine=/password/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
