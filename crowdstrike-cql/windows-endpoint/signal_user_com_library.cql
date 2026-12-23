// Description: A user COM registration points to a library in a public user folder.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Per-user class resolution can redirect a trusted application to a writable location.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Compare the class ID with the machine registration and verify subsequent module loads.
// MITRE ATT&CK: T1546.015
// Enterprise visibility: Partial
// Related YARA-L rule: signal_user_com_library

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/HKCU\\Software\\Classes\\CLSID/i
| CommandLine=/\\InprocServer32/i
| CommandLine=/\s+\/ve\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Users\\Public\\/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
