// Description: Reg.exe requests a Terminal Services ServiceDll change. Verify the resulting state and review the initiating process and user.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1505.005
// Technique scope: Terminal Services DLL (Partial)
// Rule name: Reg.exe requests a Terminal Services ServiceDll change
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: reg_terminal_services_dll_write_request
// Severity: HIGH
// Rationale: Library substitution can change remote desktop behavior.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Verify repair activity and compare the signed library against the system baseline.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Services\\TermService\\Parameters/i
| CommandLine=/\/v\s+ServiceDll/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
