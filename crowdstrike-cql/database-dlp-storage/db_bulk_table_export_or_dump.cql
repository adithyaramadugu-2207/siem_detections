// Description: Flags launches of database dump or export utilities.
// CVE: No specific CVE mapped
// Severity: HIGH
// Related YARA-L rule: db_bulk_table_export_or_dump
// MITRE ATT&CK: T1213.006
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | ImageFileName=/(mysqldump|pg_dump|bcp|sqlcmd)(\.exe)?$/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
