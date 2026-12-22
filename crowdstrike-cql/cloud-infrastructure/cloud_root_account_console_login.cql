// Cloud Root / Break-Glass Account Console Login (T1078.004)
#event_simpleName=ProcessRollup2 | CommandLine=/aws\s+sts\s+get-caller-identity/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
