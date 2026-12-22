// Description: Flags command lines associated with LSASS dumping or credential extraction.
// CVE: No specific CVE mapped
// Severity: HIGH
// Related YARA-L rule: win_lsass_credential_dump_access
// MITRE ATT&CK: T1003.001
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | CommandLine=/(comsvcs\.dll.*MiniDump|procdump.*lsass|sekurlsa)/i | table([@timestamp, cid, aid, ComputerName, ImageFileName, CommandLine])
