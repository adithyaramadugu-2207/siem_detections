// Description: Systemd links a service unit from temporary storage.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Linked untrusted unit files can control later service execution.
// Kill chain: Installation | Linux | Direct
// MITRE ATT&CK: T1543.002 Systemd Service | TA0003 Persistence, TA0004 Privilege Escalation
// Data: Linux process creation with full image, command line.
// False positives: Short-lived development sandboxes.
// Tuning: Exclude disposable build hosts and inspect backing units.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])systemctl$/i
| CommandLine=/link .*\/tmp\/.*\.service/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
