// Description: Linux copy references a temporary file and a udev rule directory.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A device rule can launch programs when hardware events occur.
// Source: Process creation with complete executable path, host and arguments.
// Tuning: Exclude signed device provisioning and check actual destination and file contents.
// MITRE ATT&CK: T1546.017
// Enterprise visibility: Partial
// Related YARA-L rule: v20_udev_rule_copy

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])cp$/i
| CommandLine=/\/tmp\//i
| CommandLine=/\.rules/i
| CommandLine=/\/etc\/udev\/rules\.d/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
