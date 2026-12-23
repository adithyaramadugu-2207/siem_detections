// Description: Registry console requests a user logon script assignment.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Future interactive logons can execute the configured script.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Check workstation bootstrap policy and verify the actual script owner.
// MITRE ATT&CK: T1037.001
// Enterprise visibility: Direct
// Related YARA-L rule: p1_user_logon_script

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Environment/i
| CommandLine=/\/v\s+UserInitMprLogonScript/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
