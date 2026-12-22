// Linux Sudoers Modification or SUID Assignment (T1548.001, T1548.003)
#event_simpleName=/(ProcessRollup2|FileWritten)/ | ((ImageFileName=/\/chmod$/ AND CommandLine=/(\+s|u\+s|\s4[0-7]{3}\s)/) OR TargetFileName=/^\/etc\/sudoers/) | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine, TargetFileName])
