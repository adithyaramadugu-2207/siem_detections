// Description: Office references recursive text file discovery and reads on an administrative share.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1039
// Technique scope: Data from Network Shared Drive (Partial)
// Rule name: Office references recursive text file discovery and reads on an administrative share
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_references_recursive_text_file_discovery_and_reads_on_an_administrative_share
// Severity: MEDIUM
// Rationale: Recursive file access may expose documents on network shares.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Confirm a network path, actual file reads and legitimate indexing.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Get-ChildItem/i
| CommandLine=/\\C\$\\Users/i
| CommandLine=/-Recurse/i
| CommandLine=/\*\.txt/i
| CommandLine=/Get-Content/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
