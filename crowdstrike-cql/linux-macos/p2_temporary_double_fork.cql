// Description: Python references daemonization and subprocess activity in shared memory.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A detached descendant can lose its original process ancestry.
// Source: Linux process creation with full image path, host and command line.
// Tuning: Exclude approved daemons and verify fork and adoption history.
// MITRE ATT&CK: T1036.009
// Enterprise visibility: Partial
// Related YARA-L rule: p2_temporary_double_fork

#event_simpleName=ProcessRollup2 event_platform=Lin
| ImageFileName=/(^|[\\\/])python3$/i
| CommandLine=/os\.fork\(/i
| CommandLine=/os\.setsid\(/i
| CommandLine=/os\._exit\(/i
| CommandLine=/\/dev\/shm\//i
| CommandLine=/subprocess/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
