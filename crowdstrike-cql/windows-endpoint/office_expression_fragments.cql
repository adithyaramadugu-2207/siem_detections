// Description: Office launches PowerShell referencing character assembly and expression evaluation.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1027.010
// Technique scope: Command Obfuscation (Partial)
// Rule name: Office launches PowerShell referencing character assembly and expression evaluation
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_launches_powershell_referencing_character_assembly_and_expression_evaluation
// Severity: HIGH
// Rationale: Constructed commands can obscure document behavior.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Confirm evaluated content using protected script logs and check signed automation.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+-join\s+/i
| CommandLine=/\[char\]/i
| CommandLine=/Invoke-Expression/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
