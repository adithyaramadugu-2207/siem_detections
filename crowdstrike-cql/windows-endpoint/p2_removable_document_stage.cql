// Description: PowerShell queries removable volumes and references copying Word documents into temporary storage.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Bulk collection into temporary storage may precede transfer.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude managed imports and verify source volume identity and actual reads.
// MITRE ATT&CK: T1025
// Enterprise visibility: Partial
// Related YARA-L rule: p2_removable_document_stage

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
