// Description: Windows backup utility requests catalog deletion.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Catalog removal can frustrate recovery before destructive activity.
// Kill chain: Actions on objectives | Windows | Direct
// MITRE ATT&CK: T1490 Inhibit System Recovery | TA0040 Impact
// Data: Windows process creation with full image, command line.
// False positives: Recovery troubleshooting.
// Tuning: Check backup operator and recovery ticket.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])wbadmin\.exe$/i
| CommandLine=/delete.*catalog/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
