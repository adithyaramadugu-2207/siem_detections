// Description: PowerShell references keyboard polling, foreground window inspection and file appends.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1056.001
// Technique scope: Keylogging (Partial)
// Rule name: PowerShell references keyboard polling, foreground window inspection and file appends
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_keyboard_polling_foreground_window_inspection_and_file_appends
// Severity: HIGH
// Rationale: The combination may record user input with window context.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check accessibility tooling and confirm runtime behavior without collecting keystrokes.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/GetAsyncKeyState/i
| CommandLine=/GetForegroundWindow/i
| CommandLine=/AppendAllText/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
