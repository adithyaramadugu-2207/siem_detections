// Description: Flags launches of database dump or export utilities.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1005, T1048
// Severity: HIGH
// Related YARA-L rule: db_bulk_table_export_or_dump

#event_simpleName=ProcessRollup2 | ImageFileName=/(mysqldump|pg_dump|bcp|sqlcmd)(\.exe)?$/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
