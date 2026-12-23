// Description: Remote WMI process creation references PowerShell.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Remote execution may cross administrative boundaries.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check destination process logs and authorized orchestration.
// MITRE ATT&CK: T1047
// Enterprise visibility: Direct
// Related YARA-L rule: p2_remote_wmi_shell

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)wmic\.exe$/i
| CommandLine=/\/node:/i
| CommandLine=/process\s+call\s+create/i
| CommandLine=/powershell/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
