// Description: A per-user Settings handler points to PowerShell.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1548.002
// Technique scope: Bypass User Account Control (Partial)
// Rule name: Per-user Settings handler points to PowerShell
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: per_user_settings_handler_points_to_powershell
// Severity: HIGH
// Rationale: Unexpected handler redirection can precede an auto-elevated launch.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check approved application handlers and confirm integrity transition in the process tree.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/HKCU\\Software\\Classes\\ms-settings\\shell\\open\\command/i
| CommandLine=/\s+\/ve\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/powershell\.exe/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
