// Description: Office invokes Net against the Domain Admins group.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Domain privilege discovery can precede targeting.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Verify read versus membership modification and approved administration.
// MITRE ATT&CK: T1069.002
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_domain_admins

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)net\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+group\s+/i
| CommandLine=/Domain\s+Admins/i
| CommandLine=/\/domain/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
