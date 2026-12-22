// HTTP Request Smuggling / Malformed Header Anomaly (T1190)
#event_simpleName=ProcessRollup2 | CommandLine=/(smuggler|Transfer-Encoding.*chunked)/i | table([@timestamp, cid, ComputerName, CommandLine])
