// Description: Rundll32 references the COM services library minidump export.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1003.001 LSASS Memory | TA0006 Credential Access
// Technique scope: LSASS Memory (Partial)
// Rule name: Rundll32 references the COM services library minidump export
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, TargetProcessId
// Related YARA-L rule: rundll32_references_the_com_services_library_minidump_export
// Severity: HIGH
// Rationale: The dump mechanism is consistent with credential access but the target must be confirmed.
// Kill chain: Actions on objectives | Windows | Partial
// Data: Windows process creation with full image, command line.
// False positives: Approved crash diagnostics.
// Tuning: Verify the target PID and require incident approval for LSASS access.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])rundll32\.exe$/i
| CommandLine=/comsvcs\.dll.*MiniDump/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
