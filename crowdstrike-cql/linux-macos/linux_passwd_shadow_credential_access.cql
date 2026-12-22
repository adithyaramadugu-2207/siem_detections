// Access or Modification of /etc/shadow or /etc/passwd (T1003.008, T1136.001)
#event_simpleName=ProcessRollup2 | CommandLine=/(cat|grep|awk|cp|tar).*\/etc\/shadow/ | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
