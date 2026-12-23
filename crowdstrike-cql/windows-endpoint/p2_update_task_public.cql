// Description: Scheduled task creation references WindowsUpdate and a public profile path.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A misleading task label can conceal an executable outside trusted update locations.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify actual task name, action and software publisher.
// MITRE ATT&CK: T1036.004
// Enterprise visibility: Partial
// Related YARA-L rule: p2_update_task_public

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)schtasks\.exe$/i
| CommandLine=/\/create/i
| CommandLine=/\/tn\s+/i
| CommandLine=/WindowsUpdate/i
| CommandLine=/\/tr\s+/i
| CommandLine=/\\Users\\Public/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
