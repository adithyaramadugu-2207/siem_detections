// Description: Registry console sets the Terminal Services library.
// CVE: No specific CVE mapped
// Rule name: Registry console sets the Terminal Services library
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: registry_console_sets_the_terminal_services_library
// Severity: HIGH
// Rationale: Library substitution can change remote desktop behavior.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Verify repair activity and compare the signed library against the system baseline.
// MITRE ATT&CK: T1505.005
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Services\\TermService\\Parameters/i
| CommandLine=/\/v\s+ServiceDll/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
