// Description: Flags Explorer or a browser launching a script interpreter with download or execution indicators.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1204.004
// Technique scope: Malicious Copy and Paste (Partial)
// Rule name: Explorer or a browser launching a script interpreter with download or execution indicators
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ParentBaseFileName, ImageFileName, CommandLine, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: explorer_or_a_browser_launching_a_script_interpreter_with_download_or_execution_indicators
// Severity: CRITICAL
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(explorer|msedge|chrome|firefox|brave)\.exe$/i
| ImageFileName=/(^|[\\\/])(powershell|pwsh|cmd|mshta|wscript|cscript)\.exe$/i
| CommandLine=/(https?:\/\/|\b(irm|iex|curl|bitsadmin|Invoke-Expression|Invoke-RestMethod)\b|(^|\s)-(e|enc|encodedcommand)(\s|:|$)|frombase64)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
