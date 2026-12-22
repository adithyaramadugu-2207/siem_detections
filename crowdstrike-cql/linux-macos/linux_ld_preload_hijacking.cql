// LD_PRELOAD / /etc/ld.so.preload Hijacking (T1574.006)
#event_simpleName=/(ProcessRollup2|FileWritten)/ | (CommandLine=/LD_PRELOAD=/ OR TargetFileName=/^\/etc\/ld\.so\.preload$/) | table([@timestamp, cid, ComputerName, UserName, CommandLine, TargetFileName])
