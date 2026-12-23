// Description: PowerShell references taskbar window pointer access together with a remote memory write.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Changing window data may redirect execution in the shell.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Exclude shell extensions and verify a nonnegative extra window offset and callback execution.
// MITRE ATT&CK: T1055.011
// Enterprise visibility: Partial
// Related YARA-L rule: review_window_extra_markers

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/GetWindowLongPtr/i
| CommandLine=/::SetWindowLongPtr/i
| CommandLine=/Shell_TrayWnd/i
| CommandLine=/WriteProcessMemory/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
