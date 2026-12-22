// Anomalous Automated User-Agent (curl/python/PowerShell) Outbound (T1071.001)
#event_simpleName=ProcessRollup2 | ImageFileName=/(curl|python|powershell)\.exe$/i | CommandLine=/http/i | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
