#event_simpleName=ProcessRollup2 | ImageFileName=/(mysqldump|pg_dump|bcp|sqlcmd)(\.exe)?$/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
