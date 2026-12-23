// Description: Touch references a system binary and temporary storage in reference mode.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Copied timestamps can conceal recent file creation.
// Source: linux process creation with host, target image and arguments.
// Tuning: Verify reference order and compare inode change time with build jobs.
// MITRE ATT&CK: T1070.006
// Enterprise visibility: Partial
// Related YARA-L rule: p2_reference_time_system_binary

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)touch$/i
| CommandLine=/\s+-r\s+/i
| CommandLine=/\/bin\//i
| CommandLine=/\/tmp\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
