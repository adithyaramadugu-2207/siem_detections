// Description: Office references a recursive bare directory listing under the public profile.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Bulk path discovery can precede collection of sensitive files.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Verify the effective directory and approved reporting templates.
// MITRE ATT&CK: T1083
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_recursive_listing

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)cmd\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/dir\s+/i
| CommandLine=/\/s/i
| CommandLine=/\/b/i
| CommandLine=/\\Users\\Public/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
