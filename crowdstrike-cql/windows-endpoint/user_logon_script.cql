// Description: Registry console requests a user logon script assignment.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1037.001
// Technique scope: Logon Script (Windows) (Direct)
// Rule name: Registry console requests a user logon script assignment
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: registry_console_requests_a_user_logon_script_assignment
// Severity: HIGH
// Rationale: Future interactive logons can execute the configured script.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Check workstation bootstrap policy and verify the actual script owner.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Environment/i
| CommandLine=/\/v\s+UserInitMprLogonScript/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
