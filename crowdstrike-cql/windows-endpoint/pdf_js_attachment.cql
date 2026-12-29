// Description: Windows Script Host references a downloaded JavaScript file with a PDF double extension.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1036.007
// Technique scope: Double File Extension (Partial)
// Rule name: Windows Script Host references a downloaded JavaScript file with a PDF double extension
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: windows_script_host_references_a_downloaded_javascript_file_with_a_pdf_double_extension
// Severity: HIGH
// Rationale: A misleading document name may disguise active script content.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify the final filename and provenance and exclude training simulations.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)wscript\.exe$/i
| CommandLine=/\\Downloads\\/i
| CommandLine=/\.pdf\.js/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
