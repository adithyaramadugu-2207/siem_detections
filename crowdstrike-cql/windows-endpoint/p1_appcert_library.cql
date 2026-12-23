// Description: Registry console adds a library to AppCertDLLs.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A registration can influence future process creation.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Inspect application compatibility deployments and resulting library loads.
// MITRE ATT&CK: T1546.009
// Enterprise visibility: Direct
// Related YARA-L rule: p1_appcert_library

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Control\\Session\s+Manager\\AppCertDlls/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
