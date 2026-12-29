// Description: Reg.exe requests an AppInit DLL path change. Verify the resulting state and review the initiating process and user.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1546.010
// Technique scope: AppInit DLLs (Direct)
// Rule name: Reg.exe requests an AppInit DLL path change
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: reg_appinit_dll_path_write_request
// Severity: HIGH
// Rationale: This registration can load code in many GUI processes.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Check legacy hooks and verify the load setting and Secure Boot state.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Windows\s+NT\\CurrentVersion\\Windows/i
| CommandLine=/\/v\s+AppInit_DLLs/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
