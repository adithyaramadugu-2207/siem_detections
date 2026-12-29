// Description: PowerShell references an explicit HTTP proxy alongside download and upload calls and evaluation.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1090.002
// Technique scope: External Proxy (Partial)
// Rule name: PowerShell references an explicit HTTP proxy alongside download and upload calls and evaluation
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_an_explicit_http_proxy_alongside_download_and_upload_calls_and_evaluation
// Severity: HIGH
// Rationale: A proxy may relay remote tasks and responses.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude managed proxy scripts and confirm the relay is external and carried the tasking.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Net\.WebProxy/i
| CommandLine=/http:\/\//i
| CommandLine=/\.Proxy/i
| CommandLine=/DownloadString/i
| CommandLine=/Invoke-Expression/i
| CommandLine=/UploadString/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
