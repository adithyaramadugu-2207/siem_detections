// Description: Office references local administrator membership through Net.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A document may identify privileged users.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check language and distinguish changes from listings.
// MITRE ATT&CK: T1069.001
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_local_admins

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)net\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+localgroup\s+administrators/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
