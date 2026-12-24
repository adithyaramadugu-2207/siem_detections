// Description: PowerShell references an explicit HTTP proxy alongside download and upload calls and evaluation.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A proxy may relay remote tasks and responses.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude managed proxy scripts and confirm the relay is external and carried the tasking.
// MITRE ATT&CK: T1090.002
// Enterprise visibility: Partial
// Related YARA-L rule: p2_explicit_proxy_tasking

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Net\.WebProxy/i
| CommandLine=/http:\/\//i
| CommandLine=/\.Proxy/i
| CommandLine=/DownloadString/i
| CommandLine=/Invoke-Expression/i
| CommandLine=/UploadString/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
