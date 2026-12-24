// Description: Python references raw packet filtering alongside subprocess control.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A socket filter may gate command activation.
// Source: Linux process creation with full image path, host and command line.
// Tuning: Exclude network diagnostics and confirm filter attachment and child execution.
// MITRE ATT&CK: T1205.002
// Enterprise visibility: Partial
// Related YARA-L rule: p2_python_packet_filter_listener

#event_simpleName=ProcessRollup2 event_platform=Lin
| ImageFileName=/(^|[\\\/])python3$/i
| CommandLine=/AF_PACKET/i
| CommandLine=/SO_ATTACH_FILTER/i
| CommandLine=/recvfrom\(/i
| CommandLine=/subprocess/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
