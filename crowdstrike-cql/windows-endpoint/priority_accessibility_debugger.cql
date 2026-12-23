// Description: Registry console sets a debugger for the Sticky Keys executable.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Accessibility program redirection may enable unexpected execution at sign-in.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Validate authorized debugging and check effective debugger data. Deduplicate the broader IFEO alert.
// MITRE ATT&CK: T1546.008
// Enterprise visibility: Direct
// Related YARA-L rule: priority_accessibility_debugger

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Image\s+File\s+Execution\s+Options\\sethc\.exe/i
| CommandLine=/\/v\s+Debugger/i
| CommandLine=/\s+\/d\s+/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
