// Description: Office requests share information including hidden shares.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1135
// Technique scope: Network Share Discovery (Direct)
// Rule name: Office requests share information including hidden shares
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_requests_share_information_including_hidden_shares
// Severity: LOW
// Rationale: A document may enumerate reachable resources.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Confirm the target and exclude approved reporting tools.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)net\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+view\s+/i
| CommandLine=/\/all/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
