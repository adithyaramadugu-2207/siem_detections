#event_simpleName=ProcessRollup2 | CommandLine=/(cat|grep|awk|cp|tar).*\/etc\/shadow/ | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
