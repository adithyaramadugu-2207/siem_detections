// Description: PowerShell references collecting documents and transforming bytes into a custom binary stream.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A custom container may conceal collected documents.
// Source: Windows process creation with full image path, host and command line.
// Tuning: Check backup software and confirm multiple documents entered the same output.
// MITRE ATT&CK: T1560.003
// Enterprise visibility: Partial
// Related YARA-L rule: p2_custom_document_container

#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/(^|[\\\/])powershell\.exe$/i
| CommandLine=/Get-ChildItem/i
| CommandLine=/\*\.docx/i
| CommandLine=/ReadAllBytes/i
| CommandLine=/BinaryWriter/i
| CommandLine=/-bxor/i
| CommandLine=/Write\(/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
