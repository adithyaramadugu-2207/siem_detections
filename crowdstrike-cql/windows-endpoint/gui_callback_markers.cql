// Description: PowerShell references a kernel callback table, remote memory writing and window messaging together.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1574.013
// Technique scope: KernelCallbackTable (Partial)
// Rule name: PowerShell references a kernel callback table, remote memory writing and window messaging together
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_a_kernel_callback_table_remote_memory_writing_and_window_messaging_together
// Severity: HIGH
// Rationale: This combination suggests an attempt to redirect a GUI callback in another process.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Exclude source scanners and instrumented GUI tests. Verify the affected callback pointer and target execution with memory telemetry.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/KernelCallbackTable/i
| CommandLine=/::WriteProcessMemory\(/i
| CommandLine=/WM_COPYDATA/i
| CommandLine=/SendMessage/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
