// MS SQL Server xp_cmdshell Enabled or Executed (T1059, T1505.001)
#event_simpleName=ProcessRollup2 | ParentBaseFileName=/^sqlservr\.exe$/i | ImageFileName=/(cmd|powershell|wscript)\.exe$/i | table([@timestamp, cid, ComputerName, CommandLine])
