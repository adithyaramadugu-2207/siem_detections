// Description: Office references recursive text file discovery and reads on an administrative share.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Recursive file access may expose documents on network shares.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Confirm a network path, actual file reads and legitimate indexing.
// MITRE ATT&CK: T1039
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_network_documents

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Get-ChildItem/i
| CommandLine=/\\C\$\\Users/i
| CommandLine=/-Recurse/i
| CommandLine=/\*\.txt/i
| CommandLine=/Get-Content/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
