// Description: Registry console points Winlogon Userinit at a public user path.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1547.004
// Technique scope: Winlogon Helper DLL (Direct)
// Rule name: Registry console points Winlogon Userinit at a public user path
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: registry_console_points_winlogon_userinit_at_a_public_user_path
// Severity: HIGH
// Rationale: User-writable logon components can execute at each sign-in.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Review kiosk customization and validate the resulting value and ACLs.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Windows\s+NT\\CurrentVersion\\Winlogon/i
| CommandLine=/\/v\s+Userinit/i
| CommandLine=/\\Users\\Public/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
