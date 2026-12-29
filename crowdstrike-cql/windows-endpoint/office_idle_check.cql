// Description: Office launches PowerShell with last input and tick count references.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1497.002
// Technique scope: User Activity Based Checks (Partial)
// Rule name: Office launches PowerShell with last input and tick count references
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_launches_powershell_with_last_input_and_tick_count_references
// Severity: LOW
// Rationale: A document may check for interactive use before acting.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check accessibility software and confirm decisions based on user activity.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/GetLastInputInfo/i
| CommandLine=/TickCount/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
