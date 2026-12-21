// BYOVD Kernel Driver Load or Service Creation From User-Writable Path
(#event_simpleName=DriverLoad TargetFileName=/\\(Users|Temp|ProgramData|AppData)\\.*\.sys$/i)
OR
(#event_simpleName=ProcessRollup2 ImageFileName=/sc\.exe$/i CommandLine=/(create|config).*kernel.*\\(Users|Temp|ProgramData)\\/i)
| table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine, TargetFileName])
