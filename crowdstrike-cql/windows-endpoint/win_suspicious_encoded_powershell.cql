// Description: Flags PowerShell launches with encoding, hidden window or policy bypass options.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Related YARA-L rule: win_suspicious_encoded_powershell
// MITRE ATT&CK: T1059.001
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2 | ImageFileName=/(powershell|pwsh)\.exe$/i | CommandLine=/(-enc|-encodedcommand|-w\s+hidden|-ep\s+bypass)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
