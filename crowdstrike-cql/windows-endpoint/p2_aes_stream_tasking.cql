// Description: PowerShell references TCP communication and AES transforms alongside dynamic evaluation.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A script may conceal command traffic in an encrypted stream.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude approved diagnostics and verify AES transforms operate on the socket data.
// MITRE ATT&CK: T1573.001
// Enterprise visibility: Partial
// Related YARA-L rule: p2_aes_stream_tasking

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/TcpClient/i
| CommandLine=/GetStream/i
| CommandLine=/Aes\]::Create/i
| CommandLine=/CreateDecryptor/i
| CommandLine=/CreateEncryptor/i
| CommandLine=/Invoke-Expression/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
