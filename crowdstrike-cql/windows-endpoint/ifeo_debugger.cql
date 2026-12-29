// Description: Registry console configures a debugger for an image launch.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1546.012
// Technique scope: Image File Execution Options Injection (Direct)
// Rule name: Registry console configures a debugger for an image launch
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: registry_console_configures_a_debugger_for_an_image_launch
// Severity: HIGH
// Rationale: Debugger redirection can intercept future launches.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Exclude approved debugger assignments by image and development host.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Image\s+File\s+Execution\s+Options\\/i
| CommandLine=/\/v\s+Debugger/i
| CommandLine=/\s+\/d\s+/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
