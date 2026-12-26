// Description: PowerShell arguments include encoding, hidden window or policy bypass markers. Inspect the complete arguments and execution result.
// CVE: No specific CVE mapped
// Rule name: PowerShell arguments include encoding, hidden window or policy bypass markers
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: powershell_launches_with_encoding_hidden_window_or_policy_bypass_options
// Severity: MEDIUM
// MITRE ATT&CK: T1059.001
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2 | ImageFileName=/(powershell|pwsh)\.exe$/i | CommandLine=/(-enc|-encodedcommand|-w\s+hidden|-ep\s+bypass)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
