// Description: Flags Explorer or a browser launching a script interpreter with download or execution indicators.
// CVE: No specific CVE mapped
// Severity: CRITICAL
// Related YARA-L rule: clickfix_fake_captcha_shell_execution
// MITRE ATT&CK: T1204.004
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(explorer|msedge|chrome|firefox|brave)\.exe$/i
| ImageFileName=/(powershell|pwsh|cmd|mshta|wscript|cscript)\.exe$/i
| CommandLine=/(http|https|irm|iex|-enc|-e\s|frombase64|curl|bitsadmin)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
