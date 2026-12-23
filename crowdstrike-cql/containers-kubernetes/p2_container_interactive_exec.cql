// Description: Kubectl requests an interactive shell in the system namespace.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Interactive access can expose cluster control workloads.
// Source: linux process creation with host, target image and arguments.
// Tuning: Verify the explicit namespace and maintenance authorization in audit logs.
// MITRE ATT&CK: T1059.013
// Enterprise visibility: Direct
// Related YARA-L rule: p2_container_interactive_exec

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)kubectl$/i
| CommandLine=/\s+exec\s+/i
| CommandLine=/\s+-it\s+/i
| CommandLine=/--\s+\/bin\/sh/i
| CommandLine=/\s+-n\s+kube-system/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
