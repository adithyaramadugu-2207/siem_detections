// General: Suspicious Encoded or Hidden PowerShell Execution
#event_simpleName=ProcessRollup2
| ImageFileName=/(powershell|pwsh)\.exe$/i
| CommandLine=/(-enc|-encodedcommand|-e\s+[A-Za-z0-9+\/=]{20,}|-w\s+hidden|-windowstyle\s+hidden|-ep\s+bypass)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, CommandLine])
