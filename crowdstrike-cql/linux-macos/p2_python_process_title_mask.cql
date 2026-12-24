// Description: Python references a kernel worker title and shared memory.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A user process may overwrite its visible identity.
// Source: Linux process creation with full image path, host and command line.
// Tuning: Compare the original image with the live title and exclude test fixtures.
// MITRE ATT&CK: T1036.011
// Enterprise visibility: Partial
// Related YARA-L rule: p2_python_process_title_mask

#event_simpleName=ProcessRollup2 event_platform=Lin
| ImageFileName=/(^|[\\\/])python3$/i
| CommandLine=/setproctitle\(/i
| CommandLine=/kworker/i
| CommandLine=/\/dev\/shm\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
