// Description: Explorer launches an executable ending in .pdf.exe from a Downloads path.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A double extension may disguise a program as a document during user activation.
// Source: Windows process creation with immediate parent image and full child image path.
// Tuning: Check download provenance and signature and exclude verified self-extracting document packages.
// MITRE ATT&CK: T1204.002
// Enterprise visibility: Partial
// Related YARA-L rule: p2_explorer_pdf_executable

#event_simpleName=ProcessRollup2 event_platform=Win
| ParentBaseFileName=/^explorer\.exe$/i
| ImageFileName=/\\Downloads.*\.pdf\.exe$/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
