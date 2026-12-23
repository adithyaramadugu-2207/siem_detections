// Description: Packet capture spans interfaces and writes to shared memory.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Broad packet collection may expose credentials or session data.
// Source: linux process creation with host, target image and arguments.
// Tuning: Check incident response authorization and capture duration.
// MITRE ATT&CK: T1040
// Enterprise visibility: Direct
// Related YARA-L rule: p2_capture_shared_memory

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)tcpdump$/i
| CommandLine=/\s+-i\s+any\s+/i
| CommandLine=/\s+-w\s+/i
| CommandLine=/\/dev\/shm\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
