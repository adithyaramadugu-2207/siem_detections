// Description: PowerShell references a thread context change with suspension, remote memory writing and resumption.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: This combination can indicate an attempt to redirect execution in a live thread.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Exclude approved debugger tests. Confirm the target thread existed before the write and resumed at the modified address.
// MITRE ATT&CK: T1055.003
// Enterprise visibility: Partial
// Related YARA-L rule: review_thread_context_change

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/SuspendThread/i
| CommandLine=/::SetThreadContext\(/i
| CommandLine=/ResumeThread/i
| CommandLine=/WriteProcessMemory/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
