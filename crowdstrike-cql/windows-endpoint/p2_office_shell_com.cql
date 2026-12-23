// Description: Office starts PowerShell referencing COM shell execution.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An unexpected document may delegate a launch to the shell.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Inspect script blocks and the resulting process before excluding document integrations.
// MITRE ATT&CK: T1559.001
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_shell_com

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/New-Object/i
| CommandLine=/\s+-ComObject\s+/i
| CommandLine=/Shell\.Application/i
| CommandLine=/ShellExecute/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
