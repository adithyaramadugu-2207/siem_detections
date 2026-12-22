// New Cloud IAM User or Programmatic Access Key Created (T1136.003, T1098.001)
#event_simpleName=ProcessRollup2 | CommandLine=/(create-access-key|create-user|service-accounts\s+keys\s+create)/i | table([@timestamp, cid, ComputerName, CommandLine])
