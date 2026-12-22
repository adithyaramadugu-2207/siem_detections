// Description: Flags PowerShell launches with encoding, hidden window or policy bypass options.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1059.001, T1027
// Severity: MEDIUM
// Related YARA-L rule: win_suspicious_encoded_powershell

#event_simpleName=ProcessRollup2 | ImageFileName=/(powershell|pwsh)\.exe$/i | CommandLine=/(-enc|-encodedcommand|-w\s+hidden|-ep\s+bypass)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
