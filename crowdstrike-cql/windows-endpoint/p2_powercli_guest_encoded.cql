// Description: PowerCLI guest execution arguments reference an encoded command.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A management host may dispatch obscured instructions into a virtual machine.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Confirm guest activity and authorized orchestration without logging credentials.
// MITRE ATT&CK: T1675
// Enterprise visibility: Partial
// Related YARA-L rule: p2_powercli_guest_encoded

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Invoke-VMScript/i
| CommandLine=/-ScriptText/i
| CommandLine=/-VM\s+/i
| CommandLine=/EncodedCommand/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
