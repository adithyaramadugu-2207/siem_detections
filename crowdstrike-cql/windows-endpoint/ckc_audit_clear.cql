// Description: Windows event utility clears the Security log.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Loss of local evidence can conceal further activity.
// Kill chain: Installation | Windows | Direct
// MITRE ATT&CK: T1685.005 Clear Windows Event Logs | TA0112 Defense Impairment
// Data: Windows process creation with full image, command line.
// False positives: Forensic lab resets.
// Tuning: Limit to documented maintenance and confirm Windows event 1102.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])wevtutil\.exe$/i
| CommandLine=/ cl .*security/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
