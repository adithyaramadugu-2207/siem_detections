// Description: Packet capture spans interfaces and writes to shared memory.
// CVE: No specific CVE mapped
// Rule name: Packet capture spans interfaces and writes to shared memory
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: packet_capture_spans_interfaces_and_writes_to_shared_memory
// Severity: HIGH
// Rationale: Broad packet collection may expose credentials or session data.
// Source: Linux process creation with host, target image and arguments.
// Tuning: Check incident response authorization and capture duration.
// MITRE ATT&CK: T1040
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)tcpdump$/i
| CommandLine=/\s+-i\s+any\s+/i
| CommandLine=/\s+-w\s+/i
| CommandLine=/\/dev\/shm\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
