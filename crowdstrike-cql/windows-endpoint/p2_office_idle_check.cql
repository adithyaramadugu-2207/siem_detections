// Description: Office launches PowerShell with last input and tick count references.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A document may check for interactive use before acting.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check accessibility software and confirm decisions based on user activity.
// MITRE ATT&CK: T1497.002
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_idle_check

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/GetLastInputInfo/i
| CommandLine=/TickCount/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
