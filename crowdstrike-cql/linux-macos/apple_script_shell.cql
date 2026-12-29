// Description: AppleScript runs a shell expression referencing a download utility.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1059.002 AppleScript | TA0002 Execution
// Technique scope: AppleScript (Direct)
// Rule name: AppleScript runs a shell expression referencing a download utility
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | macOS
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, TargetProcessId
// Related YARA-L rule: applescript_runs_a_shell_expression_referencing_a_download_utility
// Severity: HIGH
// Rationale: Scripted downloads bypass normal browser controls.
// Kill chain: Exploitation | macOS | Direct
// Data: macOS process creation with full image, command line.
// False positives: Managed software installers.
// Tuning: Check signed deployment agents and management windows.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])osascript$/i
| CommandLine=/do shell script.*curl/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
