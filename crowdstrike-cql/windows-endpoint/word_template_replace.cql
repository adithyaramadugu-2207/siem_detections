// Description: PowerShell references Downloads and requests a forced overwrite of the default Word template.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1137.001
// Technique scope: Office Template Macros (Partial)
// Rule name: PowerShell references Downloads and requests a forced overwrite of the default Word template
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_downloads_and_requests_a_forced_overwrite_of_the_default_word_template
// Severity: HIGH
// Rationale: A replacement template may introduce recurring macro execution.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check copy direction and macro contents. Exclude approved Office deployments.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Copy-Item/i
| CommandLine=/\\Downloads/i
| CommandLine=/-Destination\s+[^;]*\\Microsoft\\Templates\\Normal\.dotm\b/i
| CommandLine=/\\Microsoft\\Templates\\Normal\.dotm/i
| CommandLine=/-Force/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
