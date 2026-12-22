// Description: A web worker launches a shell that references a remote download.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An internet service spawning a download shell suggests server-side execution.
// Kill chain: Exploitation | Linux | Direct
// MITRE ATT&CK: T1059.004 Unix Shell | TA0002 Execution
// Data: Linux process creation with full image, command line and parent image.
// False positives: Application build hooks and approved health checks.
// Tuning: Allow reviewed service paths and job schedules only.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])sh$/i
| ParentBaseFileName=/^nginx$/i
| CommandLine=/curl.*http/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
