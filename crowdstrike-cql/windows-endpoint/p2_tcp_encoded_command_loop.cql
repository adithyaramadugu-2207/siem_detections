// Description: PowerShell combines TCP stream access with Base64 conversion in both directions and dynamic execution.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Bidirectional encoding around command evaluation suggests remote tasking.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude approved diagnostic agents and verify encoded requests and responses in the same stream.
// MITRE ATT&CK: T1132.001
// Enterprise visibility: Partial
// Related YARA-L rule: p2_tcp_encoded_command_loop

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/TcpClient/i
| CommandLine=/GetStream/i
| CommandLine=/FromBase64String/i
| CommandLine=/Invoke-Expression/i
| CommandLine=/ToBase64String/i
| CommandLine=/\.Write\(/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
