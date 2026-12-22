// WAF SSRF Attempt Targeting Cloud Metadata (169.254.169.254) (T1190, T1552.005)
#event_simpleName=ProcessRollup2 | CommandLine=/169\.254\.169\.254/ | table([@timestamp, cid, ComputerName, ImageFileName, CommandLine])
