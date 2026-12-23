// Description: Search utility looks for password references in a numbered process environment.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Process environment data may expose application credentials.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Review authorized diagnostics and compare process owners. Keep search results private.
// MITRE ATT&CK: T1003.007
// Enterprise visibility: Partial
// Related YARA-L rule: priority_proc_environment_password

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)grep$/i
| CommandLine=/\/proc\/[0-9]+\/environ\b/i
| CommandLine=/password/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
