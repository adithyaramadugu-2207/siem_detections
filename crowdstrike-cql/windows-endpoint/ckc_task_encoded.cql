// Description: Task Scheduler receives a task creation command referencing encoded PowerShell.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A recurring interpreter can restore access after reboot.
// Kill chain: Installation | Windows | Direct
// MITRE ATT&CK: T1053.005 Scheduled Task | TA0002 Execution, TA0003 Persistence, TA0004 Privilege Escalation
// Data: Windows process creation with full image, command line.
// False positives: Endpoint management jobs.
// Tuning: Restrict exceptions to reviewed task names and signed management parents.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])schtasks\.exe$/i
| CommandLine=/\/create.*powershell.* \-enc/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
