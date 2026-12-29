// Description: A user COM registration points to a library in a public user folder.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1546.015
// Technique scope: Component Object Model Hijacking (Partial)
// Rule name: User COM registration points to a library in a public user folder
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: user_com_registration_points_to_a_library_in_a_public_user_folder
// Severity: HIGH
// Rationale: Per-user class resolution can redirect a trusted application to a writable location.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Compare the class ID with the machine registration and verify subsequent module loads.
// Enterprise visibility: Partial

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
