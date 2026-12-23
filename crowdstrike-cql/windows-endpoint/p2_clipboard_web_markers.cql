// Description: PowerShell references clipboard access and a web request body.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Clipboard contents may leave the host.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Confirm data flow and exclude approved automation without logging clipboard data.
// MITRE ATT&CK: T1115
// Enterprise visibility: Partial
// Related YARA-L rule: p2_clipboard_web_markers

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Get-Clipboard/i
| CommandLine=/Invoke-RestMethod/i
| CommandLine=/-Body/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
