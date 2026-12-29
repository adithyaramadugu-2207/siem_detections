// Description: PowerShell references token duplication and token-based process creation alongside a command shell.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1134.002
// Technique scope: Create Process with Token (Partial)
// Rule name: PowerShell references token duplication and token-based process creation alongside a command shell
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_token_duplication_and_token_based_process_creation_alongside_a_command_shell
// Severity: HIGH
// Rationale: This combination warrants investigation for execution in another security context.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check authorized management wrappers and verify the child token SID and logon session against the caller.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/DuplicateTokenEx/i
| CommandLine=/CreateProcessWithTokenW/i
| CommandLine=/cmd\.exe/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
