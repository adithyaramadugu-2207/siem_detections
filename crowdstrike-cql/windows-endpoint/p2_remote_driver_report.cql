// Description: Driverquery requests a remote verbose machine-readable driver list.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Detailed driver inventory may inform later targeting.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check management agent ancestry and expected inventory schedule.
// MITRE ATT&CK: T1652
// Enterprise visibility: Partial
// Related YARA-L rule: p2_remote_driver_report

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)driverquery\.exe$/i
| CommandLine=/\s+\/s\s+/i
| CommandLine=/\s+\/v\s+/i
| CommandLine=/\s+\/fo\s+csv/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
