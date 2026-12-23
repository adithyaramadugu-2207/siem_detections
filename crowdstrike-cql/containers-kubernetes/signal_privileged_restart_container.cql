// Description: Container CLI requests a privileged auto-restarting container with the host root mounted.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A persistent workload may retain access to the host filesystem across reboots.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Review authorized node agents and verify the actual Docker context, mount flags and restart policy.
// MITRE ATT&CK: T1543.005
// Enterprise visibility: Direct
// Related YARA-L rule: signal_privileged_restart_container

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)docker$/i
| CommandLine=/\s+run\s+/i
| CommandLine=/--restart=always/i
| CommandLine=/--privileged/i
| CommandLine=/\s(-v\s+|--volume=)\/:\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
