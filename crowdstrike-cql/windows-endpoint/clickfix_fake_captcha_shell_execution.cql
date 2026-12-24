// Description: Flags Explorer or a browser launching a script interpreter with download or execution indicators.
// CVE: No specific CVE mapped
// Rule name: Explorer or a browser launching a script interpreter with download or execution indicators
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ParentBaseFileName, ImageFileName, CommandLine, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: explorer_or_a_browser_launching_a_script_interpreter_with_download_or_execution_indicators
// Severity: CRITICAL
// MITRE ATT&CK: T1204.004
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(explorer|msedge|chrome|firefox|brave)\.exe$/i
| ImageFileName=/(powershell|pwsh|cmd|mshta|wscript|cscript)\.exe$/i
| CommandLine=/(http|https|irm|iex|-enc|-e\s|frombase64|curl|bitsadmin)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
