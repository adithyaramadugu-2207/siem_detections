// Description: Plink requests a reverse port forward without an interactive shell.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A reverse tunnel exposes internal services through an outbound session.
// Kill chain: Command and control | Windows | Direct
// MITRE ATT&CK: T1572 Protocol Tunneling | TA0011 Command and Control
// Data: Windows process creation with full image, command line.
// False positives: Vendor support sessions.
// Tuning: Approve named support destinations and verified time windows.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])plink\.exe$/i
| CommandLine=/ \-N.* \-R/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
