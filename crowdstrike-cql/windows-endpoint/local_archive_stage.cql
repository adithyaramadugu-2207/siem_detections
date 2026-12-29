// Description: Recursive copy arguments reference user documents and public storage.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1074.001
// Technique scope: Local Data Staging (Partial)
// Rule name: Recursive copy arguments reference user documents and public storage
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: recursive_copy_arguments_reference_user_documents_and_public_storage
// Severity: HIGH
// Rationale: Sensitive documents can be staged in shared local storage.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify direction, copied files and approved migration jobs.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)robocopy\.exe$/i
| CommandLine=/\\Documents/i
| CommandLine=/\\Users\\Public\\/i
| CommandLine=/\*\.docx/i
| CommandLine=/\/s/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
