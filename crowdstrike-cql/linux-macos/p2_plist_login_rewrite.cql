// Description: PlistBuddy changes program arguments in a launch agent definition.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: The next login could execute changed instructions.
// Source: macos process creation with host, target image and arguments.
// Tuning: Check effective plist and authorized application updates.
// MITRE ATT&CK: T1647
// Enterprise visibility: Direct
// Related YARA-L rule: p2_plist_login_rewrite

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)PlistBuddy$/i
| CommandLine=/\s+-c\s+/i
| CommandLine=/Set\s+:ProgramArguments/i
| CommandLine=/LaunchAgents\//i
| CommandLine=/\.plist/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
