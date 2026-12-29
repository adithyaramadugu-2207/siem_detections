// Description: PowerShell references collecting documents and transforming bytes into a custom binary stream.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1560.003
// Technique scope: Archive via Custom Method (Partial)
// Rule name: PowerShell references collecting documents and transforming bytes into a custom binary stream
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, event_platform, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_collecting_documents_and_transforming_bytes_into_a_custom_binary_stream
// Severity: MEDIUM
// Rationale: A custom container may conceal collected documents.
// Source: Windows process creation with full image path, host and command line.
// Tuning: Check backup software and confirm multiple documents entered the same output.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/(^|[\\\/])powershell\.exe$/i
| CommandLine=/Get-ChildItem/i
| CommandLine=/\*\.docx/i
| CommandLine=/ReadAllBytes/i
| CommandLine=/BinaryWriter/i
| CommandLine=/-bxor/i
| CommandLine=/Write\(/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
