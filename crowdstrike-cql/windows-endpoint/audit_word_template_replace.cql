// Description: PowerShell references Downloads and requests a forced overwrite of the default Word template.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A replacement template may introduce recurring macro execution.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check copy direction and macro contents. Exclude approved Office deployments.
// MITRE ATT&CK: T1137.001
// Enterprise visibility: Partial
// Related YARA-L rule: audit_word_template_replace

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Copy-Item/i
| CommandLine=/\\Downloads/i
| CommandLine=/-Destination\s+[^;]*\\Microsoft\\Templates\\Normal\.dotm\b/i
| CommandLine=/\\Microsoft\\Templates\\Normal\.dotm/i
| CommandLine=/-Force/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
