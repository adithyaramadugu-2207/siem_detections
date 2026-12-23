// Description: A Windows port forwarding rule targets remote desktop traffic.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An unexpected local relay can obscure the origin of remote access.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify destination, effective listener and approved management gateways.
// MITRE ATT&CK: T1090.001
// Enterprise visibility: Partial
// Related YARA-L rule: p2_portproxy_rdp

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)netsh\.exe$/i
| CommandLine=/portproxy\s+add/i
| CommandLine=/connectport=3389/i
| CommandLine=/connectaddress=/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
