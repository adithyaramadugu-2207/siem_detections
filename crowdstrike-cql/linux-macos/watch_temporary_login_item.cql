// Description: AppleScript requests a hidden login item referencing temporary storage.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A staged application may start at subsequent sign-ins.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Check device enrollment scripts and inspect effective login items.
// MITRE ATT&CK: T1547.015
// Enterprise visibility: Direct
// Related YARA-L rule: watch_temporary_login_item

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)osascript$/i
| CommandLine=/make\s+login\s+item/i
| CommandLine=/\/tmp\//i
| CommandLine=/hidden:true/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
