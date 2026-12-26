// Description: Launch of mysqldump, pg_dump, bcp or sqlcmd. Review arguments and output files to determine whether a database export occurred.
// CVE: No specific CVE mapped
// Rule name: Launch of mysqldump, pg_dump, bcp or sqlcmd
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Database, DLP and storage
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, @timestamp, cid, ComputerName, UserName, CommandLine
// Related YARA-L rule: launches_of_database_dump_or_export_utilities
// Severity: MEDIUM
// MITRE ATT&CK: T1213.006
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | ImageFileName=/(mysqldump|pg_dump|bcp|sqlcmd)(\.exe)?$/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
