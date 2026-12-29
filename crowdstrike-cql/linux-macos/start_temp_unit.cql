// Description: Systemctl requests immediate enablement of a temporary service unit.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1569.003
// Technique scope: Systemctl (Direct)
// Rule name: Systemctl requests immediate enablement of a temporary service unit
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: systemctl_requests_immediate_enablement_of_a_temporary_service_unit
// Severity: HIGH
// Rationale: A service manager can start unreviewed privileged code.
// Source: Linux process creation with host, target image and arguments.
// Tuning: Verify the effective unit and exclude provisioning workflows.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)systemctl$/i
| CommandLine=/\s+enable\s+/i
| CommandLine=/--now/i
| CommandLine=/\/tmp\//i
| CommandLine=/\.service/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
