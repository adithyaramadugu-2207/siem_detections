// Description: PowerShell arguments include encoding, hidden window or policy bypass markers. Inspect the complete arguments and execution result.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1059.001
// Technique scope: PowerShell (Direct)
// Rule name: PowerShell arguments include encoding, hidden window or policy bypass markers
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: powershell_encoding_hidden_or_bypass_arguments
// Severity: MEDIUM
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2 | ImageFileName=/(^|[\\\/])(powershell|pwsh)\.exe$/i | CommandLine=/(-enc|-encodedcommand|-w\s+hidden|-ep\s+bypass)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
