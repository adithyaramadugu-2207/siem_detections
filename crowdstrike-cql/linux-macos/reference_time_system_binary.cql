// Description: Touch references a system binary and temporary storage in reference mode.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1070.006
// Technique scope: Timestomp (Partial)
// Rule name: Touch references a system binary and temporary storage in reference mode
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: touch_references_a_system_binary_and_temporary_storage_in_reference_mode
// Severity: MEDIUM
// Rationale: Copied timestamps can conceal recent file creation.
// Source: Linux process creation with host, target image and arguments.
// Tuning: Verify reference order and compare inode change time with build jobs.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)touch$/i
| CommandLine=/\s+-r\s+/i
| CommandLine=/\/bin\//i
| CommandLine=/\/tmp\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
