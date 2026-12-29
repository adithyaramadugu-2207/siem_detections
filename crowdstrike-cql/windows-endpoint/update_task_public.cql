// Description: Scheduled task creation references WindowsUpdate and a public profile path.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1036.004
// Technique scope: Masquerade Task or Service (Partial)
// Rule name: Scheduled task creation references WindowsUpdate and a public profile path
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: scheduled_task_creation_references_windowsupdate_and_a_public_profile_path
// Severity: HIGH
// Rationale: A misleading task label can conceal an executable outside trusted update locations.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify actual task name, action and software publisher.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)schtasks\.exe$/i
| CommandLine=/\/create/i
| CommandLine=/\/tn\s+/i
| CommandLine=/WindowsUpdate/i
| CommandLine=/\/tr\s+/i
| CommandLine=/\\Users\\Public/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
