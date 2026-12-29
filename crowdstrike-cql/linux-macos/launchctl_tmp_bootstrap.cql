// Description: Launchctl requests a system bootstrap using a temporary property list.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1569.001
// Technique scope: Launchctl (Direct)
// Rule name: Launchctl requests a system bootstrap using a temporary property list
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux or macOS
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: launchctl_requests_a_system_bootstrap_using_a_temporary_property_list
// Severity: HIGH
// Rationale: A writable service definition may execute with elevated rights.
// Source: macos process creation with host, target image and arguments.
// Tuning: Review management deployments and actual launchd jobs.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)launchctl$/i
| CommandLine=/\s+bootstrap\s+/i
| CommandLine=/system\s+/i
| CommandLine=/\/tmp\//i
| CommandLine=/\.plist/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
