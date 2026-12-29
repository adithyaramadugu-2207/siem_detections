// Description: A persistent CLR profiler path references a library in a public directory.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1574.012
// Technique scope: COR_PROFILER (Partial)
// Rule name: Persistent CLR profiler path references a library in a public directory
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: persistent_clr_profiler_path_references_a_library_in_a_public_directory
// Severity: HIGH
// Rationale: Managed applications may load a user-controlled profiler.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check development agents, profiling enablement and the actual CLR load.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)setx\.exe$/i
| CommandLine=/\s+COR_PROFILER_PATH\s+/i
| CommandLine=/\\Users\\Public/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
