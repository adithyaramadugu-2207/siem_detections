// Description: A file copy references local profile documents and PDF selection.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1005
// Technique scope: Data from Local System (Partial)
// Rule name: File copy references local profile documents and PDF selection
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: file_copy_references_local_profile_documents_and_pdf_selection
// Severity: MEDIUM
// Rationale: Bulk reads of local documents can expose sensitive material.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Confirm source path and exclude approved backups.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)robocopy\.exe$/i
| CommandLine=/C:\\Users/i
| CommandLine=/Documents/i
| CommandLine=/\*\.pdf/i
| CommandLine=/\\AppData\\Local\\Temp/i
| CommandLine=/\s+\/s/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
