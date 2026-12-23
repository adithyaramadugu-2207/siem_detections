// Description: Windows Script Host requests batch mode for downloaded JavaScript.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Suppressed prompts can hide execution of downloaded content.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify file type and software installer provenance.
// MITRE ATT&CK: T1059.007
// Enterprise visibility: Direct
// Related YARA-L rule: p2_downloaded_js_batch

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)wscript\.exe$/i
| CommandLine=/\/\/b/i
| CommandLine=/\\Downloads\\/i
| CommandLine=/\.js/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
