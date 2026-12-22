// General: Linux SUID Bit Assignment or Sudoers Modification
#event_simpleName=/(ProcessRollup2|FileWritten)/
| ((ImageFileName=/\/chmod$/ AND CommandLine=/(\+s|u\+s|\s4[0-7]{3}\s)/) OR TargetFileName=/^\/etc\/sudoers/)
| table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine, TargetFileName])
