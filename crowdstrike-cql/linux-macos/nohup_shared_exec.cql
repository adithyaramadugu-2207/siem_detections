// Description: Nohup references an executable in shared memory.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1564.011
// Technique scope: Ignore Process Interrupts (Partial)
// Rule name: Nohup references an executable in shared memory
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: nohup_references_an_executable_in_shared_memory
// Severity: MEDIUM
// Rationale: A temporary process may survive a session disconnect.
// Source: Linux process creation with host, target image and arguments.
// Tuning: Confirm executable position and exclude approved batch jobs.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)nohup$/i
| CommandLine=/\s+\/dev\/shm\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
