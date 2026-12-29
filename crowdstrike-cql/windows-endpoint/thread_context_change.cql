// Description: PowerShell references a thread context change with suspension, remote memory writing and resumption.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1055.003
// Technique scope: Thread Execution Hijacking (Partial)
// Rule name: PowerShell references a thread context change with suspension, remote memory writing and resumption
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_a_thread_context_change_with_suspension_remote_memory_writing_and_resumption
// Severity: HIGH
// Rationale: This combination can indicate an attempt to redirect execution in a live thread.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Exclude approved debugger tests. Confirm the target thread existed before the write and resumed at the modified address.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/SuspendThread/i
| CommandLine=/::SetThreadContext\(/i
| CommandLine=/ResumeThread/i
| CommandLine=/WriteProcessMemory/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
