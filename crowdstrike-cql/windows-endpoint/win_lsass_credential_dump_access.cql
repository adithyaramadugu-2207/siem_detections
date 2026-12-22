// Description: Flags command lines associated with LSASS dumping or credential extraction.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1003.001
// Severity: HIGH
// Related YARA-L rule: win_lsass_credential_dump_access

#event_simpleName=ProcessRollup2 | CommandLine=/(comsvcs\.dll.*MiniDump|procdump.*lsass|sekurlsa)/i | table([@timestamp, cid, aid, ComputerName, ImageFileName, CommandLine])
