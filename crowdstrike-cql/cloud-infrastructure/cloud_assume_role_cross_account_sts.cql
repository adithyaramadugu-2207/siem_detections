// Cross-Account Role Assumption or Impersonation (AssumeRole) (T1550.001)
#event_simpleName=ProcessRollup2 | CommandLine=/(sts\s+assume-role|impersonate-service-account)/i | table([@timestamp, cid, ComputerName, CommandLine])
