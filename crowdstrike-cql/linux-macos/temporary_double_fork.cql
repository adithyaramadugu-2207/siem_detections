// Description: Python references daemonization and subprocess activity in shared memory.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1036.009
// Technique scope: Break Process Trees (Partial)
// Rule name: Python references daemonization and subprocess activity in shared memory
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, event_platform, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: python_references_daemonization_and_subprocess_activity_in_shared_memory
// Severity: MEDIUM
// Rationale: A detached descendant can lose its original process ancestry.
// Source: Linux process creation with full image path, host and command line.
// Tuning: Exclude approved daemons and verify fork and adoption history.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 event_platform=Lin
| ImageFileName=/(^|[\\\/])python3$/i
| CommandLine=/os\.fork\(/i
| CommandLine=/os\.setsid\(/i
| CommandLine=/os\._exit\(/i
| CommandLine=/\/dev\/shm\//i
| CommandLine=/subprocess/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
