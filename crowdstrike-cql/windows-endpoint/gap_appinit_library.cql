// Description: Registry console sets an AppInit DLL path.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: This registration can load code in many GUI processes.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Check legacy hooks and verify the load setting and Secure Boot state.
// MITRE ATT&CK: T1546.010
// Enterprise visibility: Direct
// Related YARA-L rule: gap_appinit_library

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Windows\s+NT\\CurrentVersion\\Windows/i
| CommandLine=/\/v\s+AppInit_DLLs/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
