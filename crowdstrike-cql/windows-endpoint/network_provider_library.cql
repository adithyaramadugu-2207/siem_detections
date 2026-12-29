// Description: A network provider library path is set under a user profile.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1556.008
// Technique scope: Network Provider DLL (Partial)
// Rule name: Network provider library path is set under a user profile
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: network_provider_library_path_is_set_under_a_user_profile
// Severity: HIGH
// Rationale: A user-writable provider may receive authentication data at logon.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check VPN and SSO installers and verify provider order and effective path.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Services\\/i
| CommandLine=/\\NetworkProvider/i
| CommandLine=/\/v\s+ProviderPath/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Users\\/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
