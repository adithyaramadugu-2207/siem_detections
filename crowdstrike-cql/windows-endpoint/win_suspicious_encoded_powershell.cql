// Encoded or Hidden PowerShell Execution (T1059.001, T1027)
#event_simpleName=ProcessRollup2 | ImageFileName=/(powershell|pwsh)\.exe$/i | CommandLine=/(-enc|-encodedcommand|-w\s+hidden|-ep\s+bypass)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
