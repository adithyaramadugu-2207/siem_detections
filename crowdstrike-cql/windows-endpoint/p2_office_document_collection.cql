// Description: Office references recursive spreadsheet collection and copying with public storage.
// CVE: No specific CVE mapped
// Rule name: Office references recursive spreadsheet collection and copying with public storage
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_references_recursive_spreadsheet_collection_and_copying_with_public_storage
// Severity: HIGH
// Rationale: Automated document copying can collect sensitive records at scale.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Confirm source and destination, volume and approved export workflows.
// MITRE ATT&CK: T1119
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Get-ChildItem/i
| CommandLine=/-Recurse/i
| CommandLine=/Copy-Item/i
| CommandLine=/\*\.xlsx/i
| CommandLine=/\\Users\\Public/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
