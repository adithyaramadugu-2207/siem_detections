// Description: PowerShell combines an IMAP message body fetch with decoding and dynamic execution.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1071.003
// Technique scope: Mail Protocols (Partial)
// Rule name: PowerShell combines an IMAP message body fetch with decoding and dynamic execution
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_combines_an_imap_message_body_fetch_with_decoding_and_dynamic_execution
// Severity: HIGH
// Rationale: Mailbox contents may supply remote instructions.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude mail security tests and confirm mailbox access and message to process data flow.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/SslStream/i
| CommandLine=/ FETCH /i
| CommandLine=/BODY\.PEEK\[/i
| CommandLine=/FromBase64String/i
| CommandLine=/Invoke-Expression/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
