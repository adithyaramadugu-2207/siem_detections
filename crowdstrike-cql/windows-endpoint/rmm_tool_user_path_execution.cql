#event_simpleName=ProcessRollup2
| ImageFileName=/(anydesk|screenconnect|gotoassist|rustdesk|syncro|client32).*\.exe$/i
| ImageFileName=/\\(Users|Downloads|Temp|AppData|ProgramData)\\/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
