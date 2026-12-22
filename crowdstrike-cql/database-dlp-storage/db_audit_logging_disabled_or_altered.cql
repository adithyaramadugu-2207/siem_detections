// Database Audit Policy Disabled or Dropped (T1562.001)
#event_simpleName=ProcessRollup2 | CommandLine=/(ALTER SERVER AUDIT|DROP SERVER AUDIT)/i | table([@timestamp, cid, ComputerName, CommandLine])
