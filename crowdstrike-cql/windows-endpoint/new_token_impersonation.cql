// Description: PowerShell combines explicit new credentials logon semantics with impersonation.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1134.003
// Technique scope: Make and Impersonate Token (Partial)
// Rule name: PowerShell combines explicit new credentials logon semantics with impersonation
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_combines_explicit_new_credentials_logon_semantics_with_impersonation
// Severity: HIGH
// Rationale: An alternate outbound security context can mask access under another identity.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check approved deployment wrappers and correlate type 9 logon sessions with subsequent remote access.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/::LogonUser/i
| CommandLine=/LOGON32_LOGON_NEW_CREDENTIALS/i
| CommandLine=/::ImpersonateLoggedOnUser\(/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
