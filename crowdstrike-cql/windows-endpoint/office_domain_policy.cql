// Description: Office requests a domain password policy operation.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1201
// Technique scope: Password Policy Discovery (Partial)
// Rule name: Office requests a domain password policy operation
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_requests_a_domain_password_policy_operation
// Severity: HIGH
// Rationale: A document can profile domain account controls.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Verify listing versus changes and business justification.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)net\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+accounts\s+/i
| CommandLine=/\/domain/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
