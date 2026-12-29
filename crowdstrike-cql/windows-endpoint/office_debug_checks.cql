// Description: Office starts PowerShell referencing two debugger checks.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1622
// Technique scope: Debugger Evasion (Partial)
// Rule name: Office starts PowerShell referencing two debugger checks
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_starts_powershell_referencing_two_debugger_checks
// Severity: HIGH
// Rationale: Debugger awareness can alter document execution during analysis.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check developer diagnostics and verify actual debugger-dependent branching.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/IsDebuggerPresent/i
| CommandLine=/CheckRemoteDebuggerPresent/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
