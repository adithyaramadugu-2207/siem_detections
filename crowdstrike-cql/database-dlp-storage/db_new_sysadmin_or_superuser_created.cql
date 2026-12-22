// Database Sysadmin / Superuser Account Created (T1136, T1098)
#event_simpleName=ProcessRollup2 | CommandLine=/(sp_addsrvrolemember.*sysadmin|CREATE ROLE.*SUPERUSER)/i | table([@timestamp, cid, ComputerName, CommandLine])
