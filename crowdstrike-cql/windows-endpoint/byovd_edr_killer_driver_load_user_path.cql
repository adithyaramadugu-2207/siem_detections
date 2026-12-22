(#event_simpleName=DriverLoad ImageFileName=/\\(Users|Temp|ProgramData|AppData)\\.*\.sys$/i)
OR
(#event_simpleName=ProcessRollup2 ImageFileName=/sc\.exe$/i CommandLine=/(create|config).*kernel.*\\(Users|Temp|ProgramData)\\/i)
| table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine, TargetFileName])
