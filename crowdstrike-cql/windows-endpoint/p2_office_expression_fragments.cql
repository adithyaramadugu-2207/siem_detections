// Description: Office launches PowerShell referencing character assembly and expression evaluation.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Constructed commands can obscure document behavior.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Confirm evaluated content using protected script logs and check signed automation.
// MITRE ATT&CK: T1027.010
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_expression_fragments

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+-join\s+/i
| CommandLine=/\[char\]/i
| CommandLine=/Invoke-Expression/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
