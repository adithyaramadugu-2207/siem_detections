// Database Malicious CLR Assembly or Custom UDF Loaded (T1505.001)
#event_simpleName=ProcessRollup2 | CommandLine=/(CREATE ASSEMBLY|CREATE FUNCTION)/i | table([@timestamp, cid, ComputerName, CommandLine])
