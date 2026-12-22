// Description: Search utility looks for password references in Bash history.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Historical command arguments can contain credentials.
// Source: Unix process creation with host, full executable path and original arguments.
// Tuning: Identify approved secret scanning. Protect the matching output.
// MITRE ATT&CK: T1552.003
// Enterprise visibility: Direct
// Related YARA-L rule: gap_history_password_search

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)grep$/i
| CommandLine=/password/i
| CommandLine=/\.bash_history/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
