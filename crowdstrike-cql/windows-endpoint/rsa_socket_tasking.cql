// Description: PowerShell references TCP access and bidirectional RSA transforms alongside dynamic evaluation.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1573.002
// Technique scope: Asymmetric Cryptography (Partial)
// Rule name: PowerShell references TCP access and bidirectional RSA transforms alongside dynamic evaluation
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_tcp_access_and_bidirectional_rsa_transforms_alongside_dynamic_evaluation
// Severity: HIGH
// Rationale: Asymmetric encryption may conceal remote instructions.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude approved secure administration and verify RSA protects task traffic rather than an unrelated key.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/TcpClient/i
| CommandLine=/GetStream/i
| CommandLine=/RSACryptoServiceProvider/i
| CommandLine=/\.Decrypt\(/i
| CommandLine=/\.Encrypt\(/i
| CommandLine=/Invoke-Expression/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
