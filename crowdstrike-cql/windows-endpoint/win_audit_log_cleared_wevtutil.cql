// Windows Security/System Event Log Cleared (T1070.001)
#event_simpleName=ProcessRollup2 | CommandLine=/(wevtutil\s+cl|Clear-EventLog|Remove-EventLog)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
