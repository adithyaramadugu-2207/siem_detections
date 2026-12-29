// Description: Systemd links a service unit from temporary storage.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1543.002 Systemd Service | TA0003 Persistence, TA0004 Privilege Escalation
// Technique scope: Systemd Service (Direct)
// Rule name: Systemd links a service unit from temporary storage
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, TargetProcessId
// Related YARA-L rule: systemd_links_a_service_unit_from_temporary_storage
// Severity: HIGH
// Rationale: Linked untrusted unit files can control later service execution.
// Kill chain: Installation | Linux | Direct
// Data: Linux process creation with full image, command line.
// False positives: Short-lived development sandboxes.
// Tuning: Exclude disposable build hosts and inspect backing units.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])systemctl$/i
| CommandLine=/link .*\/tmp\/.*\.service/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
