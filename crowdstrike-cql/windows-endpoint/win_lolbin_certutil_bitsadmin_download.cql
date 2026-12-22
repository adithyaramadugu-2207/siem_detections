// Description: Flags Certutil or BITSAdmin commands with transfer or decoding indicators.
// CVE: No specific CVE mapped
// Severity: HIGH
// Related YARA-L rule: win_lolbin_certutil_bitsadmin_download
// MITRE ATT&CK: T1105, T1140
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | ImageFileName=/(certutil|bitsadmin)\.exe$/i | CommandLine=/(-urlcache|-decode|\/transfer|http)/i | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
