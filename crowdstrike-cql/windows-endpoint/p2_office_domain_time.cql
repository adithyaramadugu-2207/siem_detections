// Description: Office starts a domain time operation.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Domain time may be queried for environment discovery.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Distinguish queries from clock synchronization and verify administrative use.
// MITRE ATT&CK: T1124
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_domain_time

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)net\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+time\s+/i
| CommandLine=/\/domain/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
