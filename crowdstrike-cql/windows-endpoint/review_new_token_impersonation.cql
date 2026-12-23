// Description: PowerShell combines explicit new credentials logon semantics with impersonation.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An alternate outbound security context can mask access under another identity.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check approved deployment wrappers and correlate type 9 logon sessions with subsequent remote access.
// MITRE ATT&CK: T1134.003
// Enterprise visibility: Partial
// Related YARA-L rule: review_new_token_impersonation

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/::LogonUser/i
| CommandLine=/LOGON32_LOGON_NEW_CREDENTIALS/i
| CommandLine=/::ImpersonateLoggedOnUser\(/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
