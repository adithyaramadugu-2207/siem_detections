// Description: PowerShell queries removable volumes and references copying Word documents into temporary storage.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1025
// Technique scope: Data from Removable Media (Partial)
// Rule name: PowerShell queries removable volumes and references copying Word documents into temporary storage
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_queries_removable_volumes_and_references_copying_word_documents_into_temporary_storage
// Severity: MEDIUM
// Rationale: Bulk collection into temporary storage may precede transfer.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude managed imports and verify source volume identity and actual reads.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Get\-CimInstance/i
| CommandLine=/Win32_LogicalDisk/i
| CommandLine=/DriveType=2/i
| CommandLine=/DeviceID/i
| CommandLine=/Copy\-Item/i
| CommandLine=/\*\.docx/i
| CommandLine=/\-Destination \x24env:TEMP/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
