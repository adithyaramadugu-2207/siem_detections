// Description: Office invokes a domain account operation using Net.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: The request may identify domain accounts.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check for user changes and authorized directory lookups.
// MITRE ATT&CK: T1087.002
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_domain_accounts

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)net\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+user\s+/i
| CommandLine=/\/domain/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
