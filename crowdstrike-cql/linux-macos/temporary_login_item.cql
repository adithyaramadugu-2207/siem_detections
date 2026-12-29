// Description: AppleScript requests a hidden login item referencing temporary storage.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1547.015
// Technique scope: Login Items (Direct)
// Rule name: AppleScript requests a hidden login item referencing temporary storage
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: applescript_requests_a_hidden_login_item_referencing_temporary_storage
// Severity: HIGH
// Rationale: A staged application may start at subsequent sign-ins.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Check device enrollment scripts and inspect effective login items.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)osascript$/i
| CommandLine=/make\s+login\s+item/i
| CommandLine=/\/tmp\//i
| CommandLine=/hidden:true/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
