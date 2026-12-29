// Description: VS Code CLI requests persistent remote tunnel service installation.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1219.001
// Technique scope: IDE Tunneling (Direct)
// Rule name: VS Code CLI requests persistent remote tunnel service installation
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: vs_code_cli_requests_persistent_remote_tunnel_service_installation
// Severity: MEDIUM
// Rationale: Remote development service installation provides a durable interactive channel.
// Source: Process creation with complete executable path, host and arguments.
// Tuning: Verify developer host inventory, owner and change ticket.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])code\.exe$/i
| CommandLine=/tunnel/i
| CommandLine=/service/i
| CommandLine=/install/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
