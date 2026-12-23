// Description: Office opens PowerShell with a system locale query.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Document behavior may depend on the system language.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Review localization workflows and confirm the query ran.
// MITRE ATT&CK: T1614.001
// Enterprise visibility: Direct
// Related YARA-L rule: p2_office_system_locale

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Get-WinSystemLocale/i
| CommandLine=/Name/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
