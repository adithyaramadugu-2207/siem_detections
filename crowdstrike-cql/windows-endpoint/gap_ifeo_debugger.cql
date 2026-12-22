// Description: Registry console configures a debugger for an image launch.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Debugger redirection can intercept future launches.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Exclude approved debugger assignments by image and development host.
// MITRE ATT&CK: T1546.012
// Enterprise visibility: Direct
// Related YARA-L rule: gap_ifeo_debugger

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Image\s+File\s+Execution\s+Options\\/i
| CommandLine=/\/v\s+Debugger/i
| CommandLine=/\s+\/d\s+/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
