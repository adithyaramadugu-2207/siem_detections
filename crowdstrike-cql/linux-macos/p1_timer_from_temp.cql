// Description: Systemd enables a timer unit from a temporary location.
// CVE: No specific CVE mapped
// Rule name: Systemd enables a timer unit from a temporary location
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: systemd_enables_a_timer_unit_from_a_temporary_location
// Severity: HIGH
// Rationale: A staged timer can schedule recurring execution.
// Source: Unix process creation with host, full executable path and original arguments.
// Tuning: Check temporary build hosts and the associated service unit.
// MITRE ATT&CK: T1053.006
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)systemctl$/i
| CommandLine=/\s+enable\s+/i
| CommandLine=/\/tmp\//i
| CommandLine=/\.timer\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
