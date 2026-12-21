// ClickFix Explorer or Browser Spawning Download-and-Execute Shell
#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(explorer|msedge|chrome|firefox|brave)\.exe$/i
| ImageFileName=/^(powershell|pwsh|cmd|mshta|wscript|cscript)\.exe$/i
| CommandLine=/(http|https|irm|iex|-enc|-e\s|frombase64|curl|bitsadmin)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
