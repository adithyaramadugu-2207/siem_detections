// Description: Office references a recursive bare directory listing under the public profile.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1083
// Technique scope: File and Directory Discovery (Partial)
// Rule name: Office references a recursive bare directory listing under the public profile
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_references_a_recursive_bare_directory_listing_under_the_public_profile
// Severity: MEDIUM
// Rationale: Bulk path discovery can precede collection of sensitive files.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Verify the effective directory and approved reporting templates.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)cmd\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/dir\s+/i
| CommandLine=/\/s/i
| CommandLine=/\/b/i
| CommandLine=/\\Users\\Public/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
