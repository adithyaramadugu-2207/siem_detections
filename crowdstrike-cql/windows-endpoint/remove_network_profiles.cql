// Description: Forced registry deletion targets Windows network profiles.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1070.007
// Technique scope: Clear Network Connection History and Configurations (Partial)
// Rule name: Forced registry deletion targets Windows network profiles
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: forced_registry_deletion_targets_windows_network_profiles
// Severity: HIGH
// Rationale: Historical network associations may be removed.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Review network reset jobs and confirm affected keys.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+delete\s+/i
| CommandLine=/NetworkList\\Profiles/i
| CommandLine=/\s+\/f/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
