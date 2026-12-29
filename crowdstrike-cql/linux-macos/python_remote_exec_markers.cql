// Description: Inline Python combines network retrieval with dynamic execution markers.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1059.006
// Technique scope: Python (Partial)
// Rule name: Inline Python combines network retrieval with dynamic execution markers
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: inline_python_combines_network_retrieval_with_dynamic_execution_markers
// Severity: HIGH
// Rationale: The interpreter may execute unreviewed remote content.
// Source: Linux process creation with host, target image and arguments.
// Tuning: Confirm data flow and approved bootstrap tooling.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)python3$/i
| CommandLine=/\s+-c\s+/i
| CommandLine=/exec\(/i
| CommandLine=/urlopen\(/i
| CommandLine=/read\(/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
