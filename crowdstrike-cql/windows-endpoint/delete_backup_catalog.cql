// Description: Windows backup utility requests catalog deletion.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1490 Inhibit System Recovery | TA0040 Impact
// Technique scope: Inhibit System Recovery (Direct)
// Rule name: Windows backup utility requests catalog deletion
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, TargetProcessId
// Related YARA-L rule: windows_backup_utility_requests_catalog_deletion
// Severity: HIGH
// Rationale: Catalog removal can frustrate recovery before destructive activity.
// Kill chain: Actions on objectives | Windows | Direct
// Data: Windows process creation with full image, command line.
// False positives: Recovery troubleshooting.
// Tuning: Check backup operator and recovery ticket.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])wbadmin\.exe$/i
| CommandLine=/delete.*catalog/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
