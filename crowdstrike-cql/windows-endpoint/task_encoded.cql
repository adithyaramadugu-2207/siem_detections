// Description: Task Scheduler receives a task creation command referencing encoded PowerShell.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1053.005 Scheduled Task | TA0002 Execution, TA0003 Persistence, TA0004 Privilege Escalation
// Technique scope: Scheduled Task (Direct)
// Rule name: Task Scheduler receives a task creation command referencing encoded PowerShell
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, TargetProcessId
// Related YARA-L rule: task_scheduler_receives_a_task_creation_command_referencing_encoded_powershell
// Severity: HIGH
// Rationale: A recurring interpreter can restore access after reboot.
// Kill chain: Installation | Windows | Direct
// Data: Windows process creation with full image, command line.
// False positives: Endpoint management jobs.
// Tuning: Restrict exceptions to reviewed task names and signed management parents.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])schtasks\.exe$/i
| CommandLine=/\/create.*powershell.* \-enc/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
