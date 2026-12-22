// SSH Local/Remote Port Forwarding Tunnel (ssh -L/-R/-D) (T1572)
#event_simpleName=ProcessRollup2 | CommandLine=/ssh.*\s-[LRD]\s+/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
