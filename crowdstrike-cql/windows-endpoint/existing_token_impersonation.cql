// Description: PowerShell references opening and duplicating a process token alongside impersonation.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1134.001
// Technique scope: Token Impersonation/Theft (Partial)
// Rule name: PowerShell references opening and duplicating a process token alongside impersonation
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_opening_and_duplicating_a_process_token_alongside_impersonation
// Severity: HIGH
// Rationale: An existing token could grant the caller another identity without a fresh logon.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Review authorized service brokers and confirm source process ownership and effective thread identity.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/OpenProcessToken/i
| CommandLine=/DuplicateTokenEx/i
| CommandLine=/::ImpersonateLoggedOnUser\(/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
