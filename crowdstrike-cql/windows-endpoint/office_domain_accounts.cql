// Description: Office invokes a domain account operation using Net.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1087.002
// Technique scope: Domain Account (Partial)
// Rule name: Office invokes a domain account operation using Net
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_invokes_a_domain_account_operation_using_net
// Severity: HIGH
// Rationale: The request may identify domain accounts.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check for user changes and authorized directory lookups.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)net\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+user\s+/i
| CommandLine=/\/domain/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
