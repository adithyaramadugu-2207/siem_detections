// Description: PowerShell arguments reference APC queuing together with remote allocation and memory writes.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Three complementary API names suggest a potential injection attempt.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Exclude approved interop tests and source scanners. Check thread dispatch and remote memory telemetry before escalation.
// MITRE ATT&CK: T1055.004
// Enterprise visibility: Partial
// Related YARA-L rule: review_apc_memory_markers

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/QueueUserAPC/i
| CommandLine=/VirtualAllocEx/i
| CommandLine=/WriteProcessMemory/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
