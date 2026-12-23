// Description: Office requests a domain password policy operation.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A document can profile domain account controls.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Verify listing versus changes and business justification.
// MITRE ATT&CK: T1201
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_domain_policy

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)net\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+accounts\s+/i
| CommandLine=/\/domain/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
