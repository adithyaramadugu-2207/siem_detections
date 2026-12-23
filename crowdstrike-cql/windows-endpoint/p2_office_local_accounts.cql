// Description: Office uses WMIC to enumerate local user names.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A document can identify candidate local accounts.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Review inventory macros and the filter.
// MITRE ATT&CK: T1087.001
// Enterprise visibility: Direct
// Related YARA-L rule: p2_office_local_accounts

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)wmic\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/useraccount/i
| CommandLine=/localaccount=true/i
| CommandLine=/\s+get\s+/i
| CommandLine=/name/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
