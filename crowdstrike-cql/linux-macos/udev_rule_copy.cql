// Description: Linux copy references a temporary file and a udev rule directory.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1546.017
// Technique scope: Udev Rules (Partial)
// Rule name: Linux copy references a temporary file and a udev rule directory
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: linux_copy_references_a_temporary_file_and_a_udev_rule_directory
// Severity: HIGH
// Rationale: A device rule can launch programs when hardware events occur.
// Source: Process creation with complete executable path, host and arguments.
// Tuning: Exclude signed device provisioning and check actual destination and file contents.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])cp$/i
| CommandLine=/\/tmp\//i
| CommandLine=/\.rules/i
| CommandLine=/\/etc\/udev\/rules\.d/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
