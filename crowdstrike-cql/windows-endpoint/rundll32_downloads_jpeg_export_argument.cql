// Description: Rundll32 arguments reference a Downloads path and a JPEG filename followed by a comma. Check the file type, origin and export invocation.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1036.008
// Technique scope: Masquerade File Type (Partial)
// Rule name: Rundll32 arguments reference a Downloads path and a JPEG filename followed by a comma
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: rundll32_downloads_jpeg_export_argument
// Severity: HIGH
// Rationale: A library may be disguised as a photograph.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Confirm PE file type and loaded module path and check shell integrations.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)rundll32\.exe$/i
| CommandLine=/\\Downloads/i
| CommandLine=/\.jpg,/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
