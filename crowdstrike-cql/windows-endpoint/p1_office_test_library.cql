// Description: Registry console assigns a DLL under the Office test performance key.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Office can load the registered library on startup.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Validate test harnesses and inspect subsequent Office module loads.
// MITRE ATT&CK: T1137.002
// Enterprise visibility: Direct
// Related YARA-L rule: p1_office_test_library

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Microsoft\\Office\s+test\\Special\\Perf/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
