// WAF SQL Injection Probe Burst or Unblocked Payload (T1190)
#event_simpleName=ProcessRollup2 | CommandLine=/(sqlmap|union.*select)/i | table([@timestamp, cid, ComputerName, CommandLine])
