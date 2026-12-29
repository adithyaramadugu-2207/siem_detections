// Description: Reg.exe requests a debugger for the Sticky Keys executable. Verify the resulting state and review the initiating process and user.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1546.008
// Technique scope: Accessibility Features (Direct)
// Rule name: Reg.exe requests a debugger for the Sticky Keys executable
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: reg_sethc_debugger_write_request
// Severity: HIGH
// Rationale: Accessibility program redirection may enable unexpected execution at sign-in.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Validate authorized debugging and check effective debugger data. Deduplicate the broader IFEO alert.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Image\s+File\s+Execution\s+Options\\sethc\.exe/i
| CommandLine=/\/v\s+Debugger/i
| CommandLine=/\s+\/d\s+/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
