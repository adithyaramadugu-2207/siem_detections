// Description: Container CLI requests a privileged auto-restarting container with the host root mounted.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1543.005
// Technique scope: Container Service (Direct)
// Rule name: Container CLI requests a privileged auto-restarting container with the host root mounted
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Containers kubernetes
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: container_cli_requests_a_privileged_auto_restarting_container_with_the_host_root_mounted
// Severity: HIGH
// Rationale: A persistent workload may retain access to the host filesystem across reboots.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Review authorized node agents and verify the actual Docker context, mount flags and restart policy.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)docker$/i
| CommandLine=/\s+run\s+/i
| CommandLine=/--restart=always/i
| CommandLine=/--privileged/i
| CommandLine=/\s(-v\s+|--volume=)\/:\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
