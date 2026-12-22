// Description: VS Code CLI requests persistent remote tunnel service installation.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Remote development service installation provides a durable interactive channel.
// Source: Process creation with complete executable path, host and arguments.
// Tuning: Verify developer host inventory, owner and change ticket.
// MITRE ATT&CK: T1219.001
// Enterprise visibility: Direct
// Related YARA-L rule: v20_ide_tunnel_service

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])code\.exe$/i
| CommandLine=/tunnel/i
| CommandLine=/service/i
| CommandLine=/install/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
