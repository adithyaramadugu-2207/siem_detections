// Description: PowerShell references taskbar window pointer access together with a remote memory write.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1055.011
// Technique scope: Extra Window Memory Injection (Partial)
// Rule name: PowerShell references taskbar window pointer access together with a remote memory write
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_taskbar_window_pointer_access_together_with_a_remote_memory_write
// Severity: HIGH
// Rationale: Changing window data may redirect execution in the shell.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Exclude shell extensions and verify a nonnegative extra window offset and callback execution.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/GetWindowLongPtr/i
| CommandLine=/::SetWindowLongPtr/i
| CommandLine=/Shell_TrayWnd/i
| CommandLine=/WriteProcessMemory/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
