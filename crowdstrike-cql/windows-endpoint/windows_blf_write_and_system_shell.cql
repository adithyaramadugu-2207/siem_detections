#event_simpleName=/FileWritten$/
| TargetFileName=/\\(Users|Temp|ProgramData)\\.*\.blf$/i
| table([@timestamp, cid, aid, ComputerName, TargetFileName])
