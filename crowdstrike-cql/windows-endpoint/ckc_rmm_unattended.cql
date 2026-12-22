// Description: AnyDesk installation requests automatic startup.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Unapproved unattended access can provide durable remote control.
// Kill chain: Command and control | Windows | Partial
// MITRE ATT&CK: T1219.002 Remote Desktop Software | TA0011 Command and Control
// Data: Windows process creation with full image, command line.
// False positives: Authorized remote support installation.
// Tuning: Check deployment agent, signer and support ticket.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])anydesk\.exe$/i
| CommandLine=/\-\-install.*\-\-start\-with\-win/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
