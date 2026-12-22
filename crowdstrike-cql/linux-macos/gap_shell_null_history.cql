// Description: Environment utility starts interactive Bash with history directed to the null device.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Interactive commands may leave no persistent shell history.
// Source: Unix process creation with host, full executable path and original arguments.
// Tuning: Exclude ephemeral lab shells and documented privacy controls.
// MITRE ATT&CK: T1690
// Enterprise visibility: Direct
// Related YARA-L rule: gap_shell_null_history

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)env$/i
| CommandLine=/HISTFILE=\/dev\/null/i
| CommandLine=/(\s|\/)bash\s/i
| CommandLine=/\s-i(\s|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
