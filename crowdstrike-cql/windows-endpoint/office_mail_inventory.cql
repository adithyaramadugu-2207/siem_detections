// Description: Office invokes an unrestricted mailbox enumeration query.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1087.003
// Technique scope: Email Account (Direct)
// Rule name: Office invokes an unrestricted mailbox enumeration query
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_invokes_an_unrestricted_mailbox_enumeration_query
// Severity: LOW
// Rationale: Document-driven directory collection may expose organization-wide email identities.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Verify the Exchange session and authorized reporting workbooks.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Get-Mailbox/i
| CommandLine=/ResultSize\s+Unlimited/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
