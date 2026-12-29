// Description: SSH requests reverse forwarding with failure enforcement.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1572 Protocol Tunneling | TA0011 Command and Control
// Technique scope: Protocol Tunneling (Direct)
// Rule name: SSH requests reverse forwarding with failure enforcement
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, TargetProcessId
// Related YARA-L rule: ssh_requests_reverse_forwarding_with_failure_enforcement
// Severity: HIGH
// Rationale: A persistent reverse tunnel may cross segmentation controls.
// Kill chain: Command and control | Linux | Direct
// Data: Linux process creation with full image, command line.
// False positives: Managed reverse tunnels.
// Tuning: Restrict to documented bastions and automation identities.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])ssh$/i
| CommandLine=/ExitOnForwardFailure=yes.* \-R/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
