// Cloud KMS Encryption Key Disabled or Scheduled for Deletion (T1485, T1486)
#event_simpleName=ProcessRollup2 | CommandLine=/(schedule-key-deletion|disable-key)/i | table([@timestamp, cid, ComputerName, CommandLine])
