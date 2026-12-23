// Description: Systemctl requests immediate enablement of a temporary service unit.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A service manager can start unreviewed privileged code.
// Source: linux process creation with host, target image and arguments.
// Tuning: Verify the effective unit and exclude provisioning workflows.
// MITRE ATT&CK: T1569.003
// Enterprise visibility: Direct
// Related YARA-L rule: p2_start_temp_unit

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)systemctl$/i
| CommandLine=/\s+enable\s+/i
| CommandLine=/--now/i
| CommandLine=/\/tmp\//i
| CommandLine=/\.service/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
