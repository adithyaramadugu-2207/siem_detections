// Description: Bash command text references an HTTPS download, a temporary path and an exit trap.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1546.005
// Technique scope: Trap (Partial)
// Rule name: Bash command text references an HTTPS download, a temporary path and an exit trap
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: bash_command_text_references_an_https_download_a_temporary_path_and_an_exit_trap
// Severity: MEDIUM
// Rationale: The hook can execute staged content when the shell exits.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Exclude routine build cleanup and inspect the handler and file owner.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)bash$/i
| CommandLine=/\s+-c\s+/i
| CommandLine=/\btrap\s+/i
| CommandLine=/\/tmp\//i
| CommandLine=/curl\s+/i
| CommandLine=/https:\/\//i
| CommandLine=/\sEXIT\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
