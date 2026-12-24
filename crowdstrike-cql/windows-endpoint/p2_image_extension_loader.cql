// Description: The DLL loader references an export on a downloaded file with a JPEG extension.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A library may be disguised as a photograph.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Confirm PE file type and loaded module path and check shell integrations.
// MITRE ATT&CK: T1036.008
// Enterprise visibility: Partial
// Related YARA-L rule: p2_image_extension_loader

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)rundll32\.exe$/i
| CommandLine=/\\Downloads/i
| CommandLine=/\.jpg,/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
