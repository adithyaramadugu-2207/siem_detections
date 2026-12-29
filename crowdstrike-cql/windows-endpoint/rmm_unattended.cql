// Description: AnyDesk installation requests automatic startup.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1219.002 Remote Desktop Software | TA0011 Command and Control
// Technique scope: Remote Desktop Software (Partial)
// Rule name: AnyDesk installation requests automatic startup
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, TargetProcessId
// Related YARA-L rule: anydesk_installation_requests_automatic_startup
// Severity: HIGH
// Rationale: Unapproved unattended access can provide durable remote control.
// Kill chain: Command and control | Windows | Partial
// Data: Windows process creation with full image, command line.
// False positives: Authorized remote support installation.
// Tuning: Check deployment agent, signer and support ticket.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])anydesk\.exe$/i
| CommandLine=/\-\-install.*\-\-start\-with\-win/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
