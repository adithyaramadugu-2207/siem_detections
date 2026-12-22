// Container Deployed From Public/Unapproved Registry (T1204.003)
#event_simpleName=ProcessRollup2 | CommandLine=/docker\s+pull/i | table([@timestamp, cid, ComputerName, CommandLine])
