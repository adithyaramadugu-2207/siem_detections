// Description: The DLL loader references an export on a downloaded file with a JPEG extension.
// CVE: No specific CVE mapped
// Rule name: DLL loader references an export on a downloaded file with a JPEG extension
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
