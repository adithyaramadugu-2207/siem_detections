// Unauthorized or User-Path RMM Execution (AnyDesk / ScreenConnect / RustDesk / Syncro / NetSupport)
#event_simpleName=ProcessRollup2
| ImageFileName=/(anydesk|screenconnect|gotoassist|rustdesk|syncro|client32).*\.exe$/i
| TargetFileName=/\\(Users|Downloads|Temp|AppData|ProgramData)\\/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
