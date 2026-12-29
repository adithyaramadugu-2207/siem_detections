// Description: AutoIt launches with an AU3 script path under Downloads. Verify the resulting state and review the initiating process and user.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1059.010
// Technique scope: AutoHotKey & AutoIT (Direct)
// Rule name: AutoIt launches with an AU3 script path under Downloads
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: autoit_downloads_au3_launch
// Severity: MEDIUM
// Rationale: Downloaded automation can perform unattended desktop actions.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify the script origin and exclude approved software packaging.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)AutoIt3\.exe$/i
| CommandLine=/\\Downloads\\/i
| CommandLine=/\.au3/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
