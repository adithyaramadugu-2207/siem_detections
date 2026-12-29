// Description: Plink requests a reverse port forward without an interactive shell.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1572 Protocol Tunneling | TA0011 Command and Control
// Technique scope: Protocol Tunneling (Direct)
// Rule name: Plink requests a reverse port forward without an interactive shell
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | VPN and remote access
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, TargetProcessId
// Related YARA-L rule: plink_requests_a_reverse_port_forward_without_an_interactive_shell
// Severity: HIGH
// Rationale: A reverse tunnel exposes internal services through an outbound session.
// Kill chain: Command and control | Windows | Direct
// Data: Windows process creation with full image, command line.
// False positives: Vendor support sessions.
// Tuning: Approve named support destinations and verified time windows.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])plink\.exe$/i
| CommandLine=/ \-N.* \-R/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
