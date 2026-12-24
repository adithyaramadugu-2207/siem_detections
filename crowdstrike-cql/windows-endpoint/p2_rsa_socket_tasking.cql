// Description: PowerShell references TCP access and bidirectional RSA transforms alongside dynamic evaluation.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Asymmetric encryption may conceal remote instructions.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude approved secure administration and verify RSA protects task traffic rather than an unrelated key.
// MITRE ATT&CK: T1573.002
// Enterprise visibility: Partial
// Related YARA-L rule: p2_rsa_socket_tasking

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/TcpClient/i
| CommandLine=/GetStream/i
| CommandLine=/RSACryptoServiceProvider/i
| CommandLine=/\.Decrypt\(/i
| CommandLine=/\.Encrypt\(/i
| CommandLine=/Invoke-Expression/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
