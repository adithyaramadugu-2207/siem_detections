// Description: Bash command text references an HTTPS download, a temporary path and an exit trap.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: The hook can execute staged content when the shell exits.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Exclude routine build cleanup and inspect the handler and file owner.
// MITRE ATT&CK: T1546.005
// Enterprise visibility: Partial
// Related YARA-L rule: audit_shell_exit_trap

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)bash$/i
| CommandLine=/\s+-c\s+/i
| CommandLine=/\btrap\s+/i
| CommandLine=/\/tmp\//i
| CommandLine=/curl\s+/i
| CommandLine=/https:\/\//i
| CommandLine=/\sEXIT\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
