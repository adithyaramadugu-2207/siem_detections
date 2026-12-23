// Description: PowerShell references keyboard polling, foreground window inspection and file appends.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: The combination may record user input with window context.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check accessibility tooling and confirm runtime behavior without collecting keystrokes.
// MITRE ATT&CK: T1056.001
// Enterprise visibility: Partial
// Related YARA-L rule: p2_keyboard_polling_markers

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/GetAsyncKeyState/i
| CommandLine=/GetForegroundWindow/i
| CommandLine=/AppendAllText/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
