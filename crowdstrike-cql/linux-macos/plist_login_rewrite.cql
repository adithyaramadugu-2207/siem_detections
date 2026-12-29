// Description: PlistBuddy changes program arguments in a launch agent definition.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1647
// Technique scope: Plist File Modification (Direct)
// Rule name: PlistBuddy changes program arguments in a launch agent definition
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux or macOS
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: plistbuddy_changes_program_arguments_in_a_launch_agent_definition
// Severity: HIGH
// Rationale: The next login could execute changed instructions.
// Source: macos process creation with host, target image and arguments.
// Tuning: Check effective plist and authorized application updates.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)PlistBuddy$/i
| CommandLine=/\s+-c\s+/i
| CommandLine=/Set\s+:ProgramArguments/i
| CommandLine=/LaunchAgents\//i
| CommandLine=/\.plist/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
