// Kubernetes API Request by system:anonymous Allowed (T1190, T1078)
#event_simpleName=ProcessRollup2 | CommandLine=/kubectl.*--insecure-skip-tls-verify/i | table([@timestamp, cid, ComputerName, CommandLine])
