// Description: Office invokes Net against the Domain Admins group.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1069.002
// Technique scope: Domain Groups (Partial)
// Rule name: Office invokes Net against the Domain Admins group
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_invokes_net_against_the_domain_admins_group
// Severity: HIGH
// Rationale: Domain privilege discovery can precede targeting.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Verify read versus membership modification and approved administration.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)net\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+group\s+/i
| CommandLine=/Domain\s+Admins/i
| CommandLine=/\/domain/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
