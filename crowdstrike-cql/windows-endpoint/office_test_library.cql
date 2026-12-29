// Description: Registry console assigns a DLL under the Office test performance key.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1137.002
// Technique scope: Office Test (Direct)
// Rule name: Registry console assigns a DLL under the Office test performance key
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: registry_console_assigns_a_dll_under_the_office_test_performance_key
// Severity: HIGH
// Rationale: Office can load the registered library on startup.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Validate test harnesses and inspect subsequent Office module loads.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Microsoft\\Office\s+test\\Special\\Perf/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
