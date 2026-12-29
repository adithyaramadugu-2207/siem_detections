// Description: PowerShell arguments reference APC queuing together with remote allocation and memory writes.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1055.004
// Technique scope: Asynchronous Procedure Call (Partial)
// Rule name: PowerShell arguments reference APC queuing together with remote allocation and memory writes
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_arguments_reference_apc_queuing_together_with_remote_allocation_and_memory_writes
// Severity: HIGH
// Rationale: Three complementary API names suggest a potential injection attempt.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Exclude approved interop tests and source scanners. Check thread dispatch and remote memory telemetry before escalation.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/QueueUserAPC/i
| CommandLine=/VirtualAllocEx/i
| CommandLine=/WriteProcessMemory/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
