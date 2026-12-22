// Description: SSH requests reverse forwarding with failure enforcement.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A persistent reverse tunnel may cross segmentation controls.
// Kill chain: Command and control | Linux | Direct
// MITRE ATT&CK: T1572 Protocol Tunneling | TA0011 Command and Control
// Data: Linux process creation with full image, command line.
// False positives: Managed reverse tunnels.
// Tuning: Restrict to documented bastions and automation identities.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])ssh$/i
| CommandLine=/ExitOnForwardFailure=yes.* \-R/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
