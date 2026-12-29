// Description: Office launches PowerShell referencing Excel DDE channel initiation and command execution.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1559.002
// Technique scope: Dynamic Data Exchange (Partial)
// Rule name: Office launches PowerShell referencing Excel DDE channel initiation and command execution
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_launches_powershell_referencing_excel_dde_channel_initiation_and_command_execution
// Severity: HIGH
// Rationale: An unexpected document may dispatch commands through an automation channel.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check approved finance workflows, actual DDE traffic and downstream process activity.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Excel\.Application/i
| CommandLine=/DDEInitiate/i
| CommandLine=/DDEExecute/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
