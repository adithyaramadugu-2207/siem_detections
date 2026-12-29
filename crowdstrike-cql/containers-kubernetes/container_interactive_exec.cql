// Description: Kubectl requests an interactive shell in the system namespace.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1059.013
// Technique scope: Container CLI/API (Direct)
// Rule name: Kubectl requests an interactive shell in the system namespace
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Containers kubernetes
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: kubectl_requests_an_interactive_shell_in_the_system_namespace
// Severity: MEDIUM
// Rationale: Interactive access can expose cluster control workloads.
// Source: Linux process creation with host, target image and arguments.
// Tuning: Verify the explicit namespace and maintenance authorization in audit logs.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)kubectl$/i
| CommandLine=/\s+exec\s+/i
| CommandLine=/\s+-it\s+/i
| CommandLine=/--\s+\/bin\/sh/i
| CommandLine=/\s+-n\s+kube-system/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
