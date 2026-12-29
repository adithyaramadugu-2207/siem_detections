// Description: Registry utility arguments reference a service ImagePath update and a public profile executable.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1574.011
// Technique scope: Services Registry Permissions Weakness (Partial)
// Rule name: Registry utility arguments reference a service ImagePath update and a public profile executable
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: registry_utility_arguments_reference_a_service_imagepath_update_and_a_public_profile_executable
// Severity: HIGH
// Rationale: A service start could execute a user-controlled file with service privileges.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check deployment tooling, effective key permissions, previous service ownership and the actual executable loaded.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\CurrentControlSet\\Services/i
| CommandLine=/\s+\/v\s+ImagePath\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Users\\Public/i
| CommandLine=/\.exe/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
