// Description: PowerShell combines an IMAP message body fetch with decoding and dynamic execution.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Mailbox contents may supply remote instructions.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude mail security tests and confirm mailbox access and message to process data flow.
// MITRE ATT&CK: T1071.003
// Enterprise visibility: Partial
// Related YARA-L rule: p2_imap_command_fetch

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/SslStream/i
| CommandLine=/ FETCH /i
| CommandLine=/BODY\.PEEK\[/i
| CommandLine=/FromBase64String/i
| CommandLine=/Invoke-Expression/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
