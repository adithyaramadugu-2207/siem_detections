// Description: tcpdump requests capture on all interfaces with an output path under /dev/shm. Check for an actual capture file and authorized diagnostics.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1040
// Technique scope: Network Sniffing (Direct)
// Rule name: tcpdump requests capture on all interfaces with an output path under /dev/shm
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: tcpdump_any_interface_shm_output_request
// Severity: HIGH
// Rationale: Broad packet collection may expose credentials or session data.
// Source: Linux process creation with host, target image and arguments.
// Tuning: Check incident response authorization and capture duration.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)tcpdump$/i
| CommandLine=/\s+-i\s+any\s+/i
| CommandLine=/\s+-w\s+/i
| CommandLine=/\/dev\/shm\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
