// Description: Office invokes an unrestricted mailbox enumeration query.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Document-driven directory collection may expose organization-wide email identities.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Verify the Exchange session and authorized reporting workbooks.
// MITRE ATT&CK: T1087.003
// Enterprise visibility: Direct
// Related YARA-L rule: p2_office_mail_inventory

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Get-Mailbox/i
| CommandLine=/ResultSize\s+Unlimited/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
