// Description: PowerShell references a kernel callback table, remote memory writing and window messaging together.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: This combination suggests an attempt to redirect a GUI callback in another process.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Exclude source scanners and instrumented GUI tests. Verify the affected callback pointer and target execution with memory telemetry.
// MITRE ATT&CK: T1574.013
// Enterprise visibility: Partial
// Related YARA-L rule: review_gui_callback_markers

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/KernelCallbackTable/i
| CommandLine=/::WriteProcessMemory\(/i
| CommandLine=/WM_COPYDATA/i
| CommandLine=/SendMessage/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
