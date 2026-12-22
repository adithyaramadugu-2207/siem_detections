#event_simpleName=ProcessRollup2 | CommandLine=/(curl|wget).*\|\s*(sh|bash|python|perl)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
