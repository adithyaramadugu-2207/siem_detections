// Description: Wevtutil arguments request clearing the Windows Security log. Verify the resulting state and review the initiating process and user.
// CVE: No specific CVE mapped
// Rule name: Wevtutil arguments request clearing the Windows Security log
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, TargetProcessId
// Related YARA-L rule: windows_event_utility_clears_the_security_log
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
