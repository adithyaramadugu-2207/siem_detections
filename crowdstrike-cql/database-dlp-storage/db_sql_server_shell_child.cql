#event_simpleName=ProcessRollup2 | ParentBaseFileName=/^sqlservr\.exe$/i | ImageFileName=/(cmd|powershell|wscript)\.exe$/i | table([@timestamp, cid, ComputerName, CommandLine])
