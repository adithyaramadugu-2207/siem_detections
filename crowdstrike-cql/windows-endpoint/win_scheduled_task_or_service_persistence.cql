// Scheduled Task or Service Persistence in User Path (T1053.005, T1543.003)
#event_simpleName=ProcessRollup2 | ImageFileName=/(schtasks|sc)\.exe$/i | CommandLine=/(\/create|create\s+).*\\(Users|Temp|ProgramData|AppData)\\/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
