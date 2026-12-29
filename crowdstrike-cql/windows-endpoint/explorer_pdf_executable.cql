// Description: Explorer launches an executable ending in .pdf.exe from a Downloads path.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1204.002
// Technique scope: Malicious File (Partial)
// Rule name: Explorer launches an executable ending in .pdf.exe from a Downloads path
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, event_platform, ParentBaseFileName, ImageFileName, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: explorer_launches_an_executable_ending_in_pdf_exe_from_a_downloads_path
// Severity: HIGH
// Rationale: A double extension may disguise a program as a document during user activation.
// Source: Windows process creation with immediate parent image and full child image path.
// Tuning: Check download provenance and signature and exclude verified self-extracting document packages.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 event_platform=Win
| ParentBaseFileName=/^explorer\.exe$/i
| ImageFileName=/\\Downloads.*\.pdf\.exe$/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
