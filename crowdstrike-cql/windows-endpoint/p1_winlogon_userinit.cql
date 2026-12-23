// Description: Registry console points Winlogon Userinit at a public user path.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: User-writable logon components can execute at each sign-in.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Review kiosk customization and validate the resulting value and ACLs.
// MITRE ATT&CK: T1547.004
// Enterprise visibility: Direct
// Related YARA-L rule: p1_winlogon_userinit

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Windows\s+NT\\CurrentVersion\\Winlogon/i
| CommandLine=/\/v\s+Userinit/i
| CommandLine=/\\Users\\Public/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
