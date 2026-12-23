// Description: Windows Script Host references a downloaded JavaScript file with a PDF double extension.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A misleading document name may disguise active script content.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify the final filename and provenance and exclude training simulations.
// MITRE ATT&CK: T1036.007
// Enterprise visibility: Partial
// Related YARA-L rule: p2_pdf_js_attachment

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)wscript\.exe$/i
| CommandLine=/\\Downloads\\/i
| CommandLine=/\.pdf\.js/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
