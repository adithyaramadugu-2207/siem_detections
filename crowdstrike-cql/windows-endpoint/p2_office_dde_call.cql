// Description: Office launches PowerShell referencing Excel DDE channel initiation and command execution.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An unexpected document may dispatch commands through an automation channel.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check approved finance workflows, actual DDE traffic and downstream process activity.
// MITRE ATT&CK: T1559.002
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_dde_call

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Excel\.Application/i
| CommandLine=/DDEInitiate/i
| CommandLine=/DDEExecute/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
