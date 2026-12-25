// Description: Flags command lines associated with LSASS dumping or credential extraction.
// CVE: No specific CVE mapped
// Rule name: Suspicious LSASS process access or credential dumping command lines
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, CommandLine, @timestamp, cid, aid, ComputerName, ImageFileName
// Related YARA-L rule: suspicious_lsass_process_access_or_credential_dumping_command_lines
// Severity: HIGH
// MITRE ATT&CK: T1003.001
// Enterprise visibility: Partial
// Scope: Command-line evidence only. Process handle access requires separate endpoint audit telemetry.

#event_simpleName=ProcessRollup2 | CommandLine=/(comsvcs\.dll.*MiniDump|procdump.*lsass|sekurlsa)/i | table([@timestamp, cid, aid, ComputerName, ImageFileName, CommandLine])
