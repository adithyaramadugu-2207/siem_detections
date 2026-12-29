// Description: Driverquery requests a remote verbose machine-readable driver list.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1652
// Technique scope: Device Driver Discovery (Partial)
// Rule name: Driverquery requests a remote verbose machine-readable driver list
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: driverquery_requests_a_remote_verbose_machine_readable_driver_list
// Severity: MEDIUM
// Rationale: Detailed driver inventory may inform later targeting.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check management agent ancestry and expected inventory schedule.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)driverquery\.exe$/i
| CommandLine=/\s+\/s\s+/i
| CommandLine=/\s+\/v\s+/i
| CommandLine=/\s+\/fo\s+csv/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
