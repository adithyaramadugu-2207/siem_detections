// Description: A per-user Settings handler points to PowerShell.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Unexpected handler redirection can precede an auto-elevated launch.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check approved application handlers and confirm integrity transition in the process tree.
// MITRE ATT&CK: T1548.002
// Enterprise visibility: Partial
// Related YARA-L rule: watch_user_settings_redirect

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/HKCU\\Software\\Classes\\ms-settings\\shell\\open\\command/i
| CommandLine=/\s+\/ve\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/powershell\.exe/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
