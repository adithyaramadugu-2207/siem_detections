// Remote Script Downloaded and Piped to Shell (curl/wget | sh) (T1059.004, T1105)
#event_simpleName=ProcessRollup2 | CommandLine=/(curl|wget).*\|\s*(sh|bash|python|perl)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
