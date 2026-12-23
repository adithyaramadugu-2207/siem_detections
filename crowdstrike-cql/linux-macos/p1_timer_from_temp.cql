// Description: Systemd enables a timer unit from a temporary location.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A staged timer can schedule recurring execution.
// Source: Unix process creation with host, full executable path and original arguments.
// Tuning: Check temporary build hosts and the associated service unit.
// MITRE ATT&CK: T1053.006
// Enterprise visibility: Direct
// Related YARA-L rule: p1_timer_from_temp

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)systemctl$/i
| CommandLine=/\s+enable\s+/i
| CommandLine=/\/tmp\//i
| CommandLine=/\.timer\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
