// Description: PowerShell references clipboard access and a web request body.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1115
// Technique scope: Clipboard Data (Partial)
// Rule name: PowerShell references clipboard access and a web request body
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_clipboard_access_and_a_web_request_body
// Severity: HIGH
// Rationale: Clipboard contents may leave the host.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Confirm data flow and exclude approved automation without logging clipboard data.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Get-Clipboard/i
| CommandLine=/Invoke-RestMethod/i
| CommandLine=/-Body/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
