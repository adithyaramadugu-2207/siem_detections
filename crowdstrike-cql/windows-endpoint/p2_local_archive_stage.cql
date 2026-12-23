// Description: Recursive copy arguments reference user documents and public storage.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Sensitive documents can be staged in shared local storage.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify direction, copied files and approved migration jobs.
// MITRE ATT&CK: T1074.001
// Enterprise visibility: Partial
// Related YARA-L rule: p2_local_archive_stage

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)robocopy\.exe$/i
| CommandLine=/\\Documents/i
| CommandLine=/\\Users\\Public\\/i
| CommandLine=/\*\.docx/i
| CommandLine=/\/s/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
