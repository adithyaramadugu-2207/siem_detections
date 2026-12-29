// Description: Office starts a domain time operation.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1124
// Technique scope: System Time Discovery (Partial)
// Rule name: Office starts a domain time operation
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_starts_a_domain_time_operation
// Severity: MEDIUM
// Rationale: Domain time may be queried for environment discovery.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Distinguish queries from clock synchronization and verify administrative use.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)net\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+time\s+/i
| CommandLine=/\/domain/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
