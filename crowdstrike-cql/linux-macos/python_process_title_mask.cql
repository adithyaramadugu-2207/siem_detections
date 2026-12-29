// Description: Python references a kernel worker title and shared memory.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1036.011
// Technique scope: Overwrite Process Arguments (Partial)
// Rule name: Python references a kernel worker title and shared memory
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, event_platform, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: python_references_a_kernel_worker_title_and_shared_memory
// Severity: MEDIUM
// Rationale: A user process may overwrite its visible identity.
// Source: Linux process creation with full image path, host and command line.
// Tuning: Compare the original image with the live title and exclude test fixtures.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 event_platform=Lin
| ImageFileName=/(^|[\\\/])python3$/i
| CommandLine=/setproctitle\(/i
| CommandLine=/kworker/i
| CommandLine=/\/dev\/shm\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
