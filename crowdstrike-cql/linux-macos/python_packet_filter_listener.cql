// Description: Python references raw packet filtering alongside subprocess control.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1205.002
// Technique scope: Socket Filters (Partial)
// Rule name: Python references raw packet filtering alongside subprocess control
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, event_platform, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: python_references_raw_packet_filtering_alongside_subprocess_control
// Severity: MEDIUM
// Rationale: A socket filter may gate command activation.
// Source: Linux process creation with full image path, host and command line.
// Tuning: Exclude network diagnostics and confirm filter attachment and child execution.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 event_platform=Lin
| ImageFileName=/(^|[\\\/])python3$/i
| CommandLine=/AF_PACKET/i
| CommandLine=/SO_ATTACH_FILTER/i
| CommandLine=/recvfrom\(/i
| CommandLine=/subprocess/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
