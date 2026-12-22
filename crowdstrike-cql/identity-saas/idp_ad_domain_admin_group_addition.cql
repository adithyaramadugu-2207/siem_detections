// Active Directory Domain/Enterprise Admins Group Addition (T1098)
#event_simpleName=ProcessRollup2 | CommandLine=/net\s+(group|localgroup)\s+.*(Domain Admins|Enterprise Admins|Administrators).*\/add/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
