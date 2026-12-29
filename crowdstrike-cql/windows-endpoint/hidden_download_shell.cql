// Description: Hidden PowerShell references HTTP content retrieval.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1564.003
// Technique scope: Hidden Window (Partial)
// Rule name: Hidden PowerShell references HTTP content retrieval
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: hidden_powershell_references_http_content_retrieval
// Severity: HIGH
// Rationale: Hidden retrieval can conceal remote script activity.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify signed deployment tools and inspect the destination.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/-WindowStyle\s+Hidden/i
| CommandLine=/DownloadString/i
| CommandLine=/http/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
