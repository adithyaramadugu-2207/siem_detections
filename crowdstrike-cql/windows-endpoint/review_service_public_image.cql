// Description: Registry utility arguments reference a service ImagePath update and a public profile executable.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A service start could execute a user-controlled file with service privileges.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check deployment tooling, effective key permissions, previous service ownership and the actual executable loaded.
// MITRE ATT&CK: T1574.011
// Enterprise visibility: Partial
// Related YARA-L rule: review_service_public_image

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\CurrentControlSet\\Services/i
| CommandLine=/\s+\/v\s+ImagePath\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Users\\Public/i
| CommandLine=/\.exe/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
