// Description: Process command line contains credential dumping indicators. Access to LSASS memory is not required.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1003.001
// Technique scope: LSASS Memory (Partial)
// Rule name: LSASS process activity or command lines referencing credential dumping tools
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, CommandLine, @timestamp, cid, aid, ComputerName, ImageFileName
// Related YARA-L rule: lsass_process_event_or_dump_command_markers
// Severity: HIGH
// Enterprise visibility: Partial
// Scope: Command-line evidence only. Process handle access requires separate endpoint audit telemetry.

#event_simpleName=ProcessRollup2 | CommandLine=/(comsvcs\.dll.*MiniDump|procdump.*lsass|sekurlsa)/i | table([@timestamp, cid, aid, ComputerName, ImageFileName, CommandLine])
