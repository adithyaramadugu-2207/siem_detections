// Description: Launch of mysqldump, pg_dump, bcp or sqlcmd. Review arguments and output files to determine whether a database export occurred.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1213.006
// Technique scope: Databases (Partial)
// Rule name: Launch of mysqldump, pg_dump, bcp or sqlcmd
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Database, DLP and storage
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, @timestamp, cid, ComputerName, UserName, CommandLine
// Related YARA-L rule: database_dump_or_sql_client_launch
// Severity: MEDIUM
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | ImageFileName=/(^|[\\\/])(mysqldump|pg_dump|bcp|sqlcmd)(\.exe)?$/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
