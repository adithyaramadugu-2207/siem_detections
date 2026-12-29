// Description: Remote WMI process creation references PowerShell.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1047
// Technique scope: Windows Management Instrumentation (Direct)
// Rule name: Remote WMI process creation references PowerShell
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: remote_wmi_process_creation_references_powershell
// Severity: HIGH
// Rationale: Remote execution may cross administrative boundaries.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check destination process logs and authorized orchestration.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)wmic\.exe$/i
| CommandLine=/\/node:/i
| CommandLine=/process\s+call\s+create/i
| CommandLine=/powershell/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
