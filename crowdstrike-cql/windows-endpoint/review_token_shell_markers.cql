// Description: PowerShell references token duplication and token-based process creation alongside a command shell.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: This combination warrants investigation for execution in another security context.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check authorized management wrappers and verify the child token SID and logon session against the caller.
// MITRE ATT&CK: T1134.002
// Enterprise visibility: Partial
// Related YARA-L rule: review_token_shell_markers

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/DuplicateTokenEx/i
| CommandLine=/CreateProcessWithTokenW/i
| CommandLine=/cmd\.exe/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
