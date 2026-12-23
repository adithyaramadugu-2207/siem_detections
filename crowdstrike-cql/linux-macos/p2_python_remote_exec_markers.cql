// Description: Inline Python combines network retrieval with dynamic execution markers.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: The interpreter may execute unreviewed remote content.
// Source: linux process creation with host, target image and arguments.
// Tuning: Confirm data flow and approved bootstrap tooling.
// MITRE ATT&CK: T1059.006
// Enterprise visibility: Partial
// Related YARA-L rule: p2_python_remote_exec_markers

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)python3$/i
| CommandLine=/\s+-c\s+/i
| CommandLine=/exec\(/i
| CommandLine=/urlopen\(/i
| CommandLine=/read\(/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
