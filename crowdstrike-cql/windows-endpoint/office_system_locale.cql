// Description: Office opens PowerShell with a system locale query.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1614.001
// Technique scope: System Language Discovery (Direct)
// Rule name: Office opens PowerShell with a system locale query
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_opens_powershell_with_a_system_locale_query
// Severity: LOW
// Rationale: Document behavior may depend on the system language.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Review localization workflows and confirm the query ran.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Get-WinSystemLocale/i
| CommandLine=/Name/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
