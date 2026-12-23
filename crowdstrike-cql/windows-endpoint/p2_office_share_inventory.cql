// Description: Office requests share information including hidden shares.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A document may enumerate reachable resources.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Confirm the target and exclude approved reporting tools.
// MITRE ATT&CK: T1135
// Enterprise visibility: Direct
// Related YARA-L rule: p2_office_share_inventory

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)net\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+view\s+/i
| CommandLine=/\/all/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
