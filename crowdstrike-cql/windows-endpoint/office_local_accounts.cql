// Description: Office uses WMIC to enumerate local user names.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1087.001
// Technique scope: Local Account (Direct)
// Rule name: Office uses WMIC to enumerate local user names
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_uses_wmic_to_enumerate_local_user_names
// Severity: HIGH
// Rationale: A document can identify candidate local accounts.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Review inventory macros and the filter.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)wmic\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/useraccount/i
| CommandLine=/localaccount=true/i
| CommandLine=/\s+get\s+/i
| CommandLine=/name/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
