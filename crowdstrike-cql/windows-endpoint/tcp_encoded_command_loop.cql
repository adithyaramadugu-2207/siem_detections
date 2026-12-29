// Description: PowerShell combines TCP stream access with Base64 conversion in both directions and dynamic execution.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1132.001
// Technique scope: Standard Encoding (Partial)
// Rule name: PowerShell combines TCP stream access with Base64 conversion in both directions and dynamic execution
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_combines_tcp_stream_access_with_base64_conversion_in_both_directions_and_dynamic_execution
// Severity: HIGH
// Rationale: Bidirectional encoding around command evaluation suggests remote tasking.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude approved diagnostic agents and verify encoded requests and responses in the same stream.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/TcpClient/i
| CommandLine=/GetStream/i
| CommandLine=/FromBase64String/i
| CommandLine=/Invoke-Expression/i
| CommandLine=/ToBase64String/i
| CommandLine=/\.Write\(/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
