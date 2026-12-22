// Description: Rundll32 references the COM services library minidump export.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: The dump mechanism is consistent with credential access but the target must be confirmed.
// Kill chain: Actions on objectives | Windows | Partial
// MITRE ATT&CK: T1003.001 LSASS Memory | TA0006 Credential Access
// Data: Windows process creation with full image, command line.
// False positives: Approved crash diagnostics.
// Tuning: Verify the target PID and require incident approval for LSASS access.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])rundll32\.exe$/i
| CommandLine=/comsvcs\.dll.*MiniDump/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
