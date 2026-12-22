// Third-Party OAuth App Granted Mail.Read / Mail.Send (T1528, T1114)
#event_simpleName=ProcessRollup2 | CommandLine=/(Mail\.Read|Mail\.Send)/i | table([@timestamp, cid, ComputerName, CommandLine])
