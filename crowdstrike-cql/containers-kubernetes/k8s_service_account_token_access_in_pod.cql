// Container Process Accessing K8s ServiceAccount Token (T1552.001)
#event_simpleName=ProcessRollup2 | CommandLine=/\/var\/run\/secrets\/kubernetes\.io\/serviceaccount\/token/ | table([@timestamp, cid, ComputerName, CommandLine])
