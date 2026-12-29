// Description: PowerCLI guest execution arguments reference an encoded command.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1675
// Technique scope: ESXi Administration Command (Partial)
// Rule name: PowerCLI guest execution arguments reference an encoded command
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powercli_guest_execution_arguments_reference_an_encoded_command
// Severity: HIGH
// Rationale: A management host may dispatch obscured instructions into a virtual machine.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Confirm guest activity and authorized orchestration without logging credentials.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Invoke-VMScript/i
| CommandLine=/-ScriptText/i
| CommandLine=/-VM\s+/i
| CommandLine=/EncodedCommand/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
