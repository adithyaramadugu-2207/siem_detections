// Description: PowerShell references TCP communication and AES transforms alongside dynamic evaluation.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1573.001
// Technique scope: Symmetric Cryptography (Partial)
// Rule name: PowerShell references TCP communication and AES transforms alongside dynamic evaluation
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_tcp_communication_and_aes_transforms_alongside_dynamic_evaluation
// Severity: HIGH
// Rationale: A script may conceal command traffic in an encrypted stream.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude approved diagnostics and verify AES transforms operate on the socket data.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/TcpClient/i
| CommandLine=/GetStream/i
| CommandLine=/Aes\]::Create/i
| CommandLine=/CreateDecryptor/i
| CommandLine=/CreateEncryptor/i
| CommandLine=/Invoke-Expression/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
