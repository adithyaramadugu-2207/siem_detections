// Description: AppleScript simulates keyboard input in a command referencing Terminal and an HTTPS download.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Simulated input can cause actions in the logged-in desktop session.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Review approved UI automation and accessibility permissions. Confirm actual input delivery.
// MITRE ATT&CK: T1674
// Enterprise visibility: Partial
// Related YARA-L rule: detect_scripted_terminal_input

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)osascript$/i
| CommandLine=/System\s+Events/i
| CommandLine=/keystroke/i
| CommandLine=/Terminal/i
| CommandLine=/curl\s+/i
| CommandLine=/https:\/\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
