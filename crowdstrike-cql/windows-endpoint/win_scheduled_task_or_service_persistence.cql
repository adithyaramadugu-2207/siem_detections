// General: Scheduled Task or Service Creation From User-Writable Path
#event_simpleName=ProcessRollup2
| ImageFileName=/(schtasks|sc)\.exe$/i
| CommandLine=/(\/create|create\s+).*\\(Users|Temp|ProgramData|AppData|Public)\\/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, CommandLine])
