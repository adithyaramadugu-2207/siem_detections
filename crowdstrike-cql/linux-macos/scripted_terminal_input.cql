// Description: AppleScript arguments reference System Events keystrokes, Terminal, curl and HTTPS. Confirm whether simulated input or a download occurred.
// CVE: No specific CVE mapped
// Rule name: AppleScript arguments reference System Events keystrokes, Terminal, curl and HTTPS
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: applescript_simulates_keyboard_input_in_a_command_referencing_terminal_and_an_https_download
// Severity: HIGH
// Rationale: Simulated input can cause actions in the logged-in desktop session.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Review approved UI automation and accessibility permissions. Confirm actual input delivery.
// MITRE ATT&CK: T1674
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)osascript$/i
| CommandLine=/System\s+Events/i
| CommandLine=/keystroke/i
| CommandLine=/Terminal/i
| CommandLine=/curl\s+/i
| CommandLine=/https:\/\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
