// Description: Rundll32 arguments reference a Downloads path and a JPEG filename followed by a comma. Check the file type, origin and export invocation.
// CVE: No specific CVE mapped
// Rule name: Rundll32 arguments reference a Downloads path and a JPEG filename followed by a comma
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: dll_loader_references_an_export_on_a_downloaded_file_with_a_jpeg_extension
// Severity: HIGH
// Rationale: A library may be disguised as a photograph.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Confirm PE file type and loaded module path and check shell integrations.
// MITRE ATT&CK: T1036.008
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)rundll32\.exe$/i
| CommandLine=/\\Downloads/i
| CommandLine=/\.jpg,/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
