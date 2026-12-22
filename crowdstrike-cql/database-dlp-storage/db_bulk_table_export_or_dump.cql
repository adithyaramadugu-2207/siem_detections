// Database Bulk Data Export / Dump (mysqldump/pg_dump/bcp) (T1005, T1048)
#event_simpleName=ProcessRollup2 | ImageFileName=/(mysqldump|pg_dump|bcp|sqlcmd)(\.exe)?$/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
