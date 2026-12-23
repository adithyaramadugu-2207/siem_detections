// Description: Nohup references an executable in shared memory.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A temporary process may survive a session disconnect.
// Source: linux process creation with host, target image and arguments.
// Tuning: Confirm executable position and exclude approved batch jobs.
// MITRE ATT&CK: T1564.011
// Enterprise visibility: Partial
// Related YARA-L rule: p2_nohup_shared_exec

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)nohup$/i
| CommandLine=/\s+\/dev\/shm\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
