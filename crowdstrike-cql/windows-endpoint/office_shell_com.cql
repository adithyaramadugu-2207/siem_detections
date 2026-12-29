// Description: Office starts PowerShell referencing COM shell execution.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1559.001
// Technique scope: Component Object Model (Partial)
// Rule name: Office starts PowerShell referencing COM shell execution
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_starts_powershell_referencing_com_shell_execution
// Severity: HIGH
// Rationale: An unexpected document may delegate a launch to the shell.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Inspect script blocks and the resulting process before excluding document integrations.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/New-Object/i
| CommandLine=/\s+-ComObject\s+/i
| CommandLine=/Shell\.Application/i
| CommandLine=/ShellExecute/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
