// Description: Office references local administrator membership through Net.
// CVE: No specific CVE mapped
// Rule name: Office references local administrator membership through Net
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_references_local_administrator_membership_through_net
// Severity: HIGH
// Rationale: A document may identify privileged users.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check language and distinguish changes from listings.
// MITRE ATT&CK: T1069.001
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)net\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+localgroup\s+administrators/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
