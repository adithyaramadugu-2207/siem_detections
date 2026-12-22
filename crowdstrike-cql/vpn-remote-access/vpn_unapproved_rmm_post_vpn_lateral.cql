// Unapproved RMM Tool Execution for Remote Access (T1219)
#event_simpleName=ProcessRollup2 | ImageFileName=/(anydesk|teamviewer|screenconnect|rustdesk|syncro)\.exe$/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
