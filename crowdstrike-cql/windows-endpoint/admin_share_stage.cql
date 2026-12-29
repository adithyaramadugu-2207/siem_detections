// Description: Recursive spreadsheet copy arguments reference documents and a remote public profile.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1074.002
// Technique scope: Remote Data Staging (Partial)
// Rule name: Recursive spreadsheet copy arguments reference documents and a remote public profile
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: recursive_spreadsheet_copy_arguments_reference_documents_and_a_remote_public_profile
// Severity: HIGH
// Rationale: An administrative share can aggregate sensitive data from multiple workstations.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check source order, file transfer direction and approved migrations.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)robocopy\.exe$/i
| CommandLine=/\\Documents/i
| CommandLine=/\\C\$\\Users\\Public/i
| CommandLine=/\*\.xlsx/i
| CommandLine=/\s+\/s/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
