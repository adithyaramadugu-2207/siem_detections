// Description: Launchctl requests a system bootstrap using a temporary property list.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A writable service definition may execute with elevated rights.
// Source: macos process creation with host, target image and arguments.
// Tuning: Review management deployments and actual launchd jobs.
// MITRE ATT&CK: T1569.001
// Enterprise visibility: Direct
// Related YARA-L rule: p2_launchctl_tmp_bootstrap

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)launchctl$/i
| CommandLine=/\s+bootstrap\s+/i
| CommandLine=/system\s+/i
| CommandLine=/\/tmp\//i
| CommandLine=/\.plist/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
