// Description: Office starts PowerShell referencing two debugger checks.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Debugger awareness can alter document execution during analysis.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check developer diagnostics and verify actual debugger-dependent branching.
// MITRE ATT&CK: T1622
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_debug_checks

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/IsDebuggerPresent/i
| CommandLine=/CheckRemoteDebuggerPresent/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
