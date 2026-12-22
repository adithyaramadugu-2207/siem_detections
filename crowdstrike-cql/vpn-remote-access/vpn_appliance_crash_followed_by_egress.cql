// VPN Appliance Daemon Crash Followed by Outbound Egress (T1190, T1059)
#event_simpleName=ProcessRollup2 | CommandLine=/(procdump|comsvcs\.dll|ntdsutil)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
