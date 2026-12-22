// Bulk Kubernetes Secrets Read/List Operation (T1552.007)
#event_simpleName=ProcessRollup2 | CommandLine=/kubectl\s+get\s+secrets/i | table([@timestamp, cid, ComputerName, CommandLine])
