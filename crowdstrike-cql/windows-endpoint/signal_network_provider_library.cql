// Description: A network provider library path is set under a user profile.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A user-writable provider may receive authentication data at logon.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check VPN and SSO installers and verify provider order and effective path.
// MITRE ATT&CK: T1556.008
// Enterprise visibility: Partial
// Related YARA-L rule: signal_network_provider_library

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
