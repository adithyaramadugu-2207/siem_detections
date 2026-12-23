// Description: Forced registry deletion targets Windows network profiles.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Historical network associations may be removed.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Review network reset jobs and confirm affected keys.
// MITRE ATT&CK: T1070.007
// Enterprise visibility: Partial
// Related YARA-L rule: p2_remove_network_profiles

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+delete\s+/i
| CommandLine=/NetworkList\\Profiles/i
| CommandLine=/\s+\/f/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
