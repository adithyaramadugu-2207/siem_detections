// Description: A file copy references local profile documents and PDF selection.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Bulk reads of local documents can expose sensitive material.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Confirm source path and exclude approved backups.
// MITRE ATT&CK: T1005
// Enterprise visibility: Partial
// Related YARA-L rule: p2_local_document_export

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)robocopy\.exe$/i
| CommandLine=/C:\\Users/i
| CommandLine=/Documents/i
| CommandLine=/\*\.pdf/i
| CommandLine=/\\AppData\\Local\\Temp/i
| CommandLine=/\s+\/s/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
