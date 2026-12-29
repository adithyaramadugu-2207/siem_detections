// Description: A Windows port forwarding rule targets remote desktop traffic.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1090.001
// Technique scope: Internal Proxy (Partial)
// Rule name: Windows port forwarding rule targets remote desktop traffic
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: windows_port_forwarding_rule_targets_remote_desktop_traffic
// Severity: HIGH
// Rationale: An unexpected local relay can obscure the origin of remote access.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify destination, effective listener and approved management gateways.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)netsh\.exe$/i
| CommandLine=/portproxy\s+add/i
| CommandLine=/connectport=3389/i
| CommandLine=/connectaddress=/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
