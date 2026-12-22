// Cloud Audit Logging Disabled or Deleted (T1562.008)
#event_simpleName=ProcessRollup2 | CommandLine=/(stop-logging|delete-trail|diagnostic-settings\s+delete|sinks\s+delete)/i | table([@timestamp, cid, ComputerName, CommandLine])
