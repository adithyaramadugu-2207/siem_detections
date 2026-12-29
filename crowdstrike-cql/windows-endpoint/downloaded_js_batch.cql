// Description: Windows Script Host requests batch mode for downloaded JavaScript.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1059.007
// Technique scope: JavaScript (Direct)
// Rule name: Windows Script Host requests batch mode for downloaded JavaScript
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: windows_script_host_requests_batch_mode_for_downloaded_javascript
// Severity: HIGH
// Rationale: Suppressed prompts can hide execution of downloaded content.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify file type and software installer provenance.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)wscript\.exe$/i
| CommandLine=/\/\/b/i
| CommandLine=/\\Downloads\\/i
| CommandLine=/\.js/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
