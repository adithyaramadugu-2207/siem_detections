// Description: Registry console sets the Terminal Services library.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Library substitution can change remote desktop behavior.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Verify repair activity and compare the signed library against the system baseline.
// MITRE ATT&CK: T1505.005
// Enterprise visibility: Partial
// Related YARA-L rule: p1_terminal_service_library

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Services\\TermService\\Parameters/i
| CommandLine=/\/v\s+ServiceDll/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
