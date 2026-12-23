// Description: PowerShell references opening and duplicating a process token alongside impersonation.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An existing token could grant the caller another identity without a fresh logon.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Review authorized service brokers and confirm source process ownership and effective thread identity.
// MITRE ATT&CK: T1134.001
// Enterprise visibility: Partial
// Related YARA-L rule: review_existing_token_impersonation

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/OpenProcessToken/i
| CommandLine=/DuplicateTokenEx/i
| CommandLine=/::ImpersonateLoggedOnUser\(/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
