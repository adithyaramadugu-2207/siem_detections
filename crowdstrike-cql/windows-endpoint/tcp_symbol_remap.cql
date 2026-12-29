// Description: PowerShell references TCP access and six-bit symbol reconstruction alongside dynamic execution.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1132.002
// Technique scope: Non-Standard Encoding (Partial)
// Rule name: PowerShell references TCP access and six-bit symbol reconstruction alongside dynamic execution
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_tcp_access_and_six_bit_symbol_reconstruction_alongside_dynamic_execution
// Severity: MEDIUM
// Rationale: A script may decode tasking with a custom character map.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude encoding tests and confirm the alphabet is nonstandard and applied to received bytes.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/TcpClient/i
| CommandLine=/GetStream/i
| CommandLine=/ToCharArray/i
| CommandLine=/IndexOf\(/i
| CommandLine=/ -shl 6/i
| CommandLine=/ -bor /i
| CommandLine=/Invoke-Expression/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
