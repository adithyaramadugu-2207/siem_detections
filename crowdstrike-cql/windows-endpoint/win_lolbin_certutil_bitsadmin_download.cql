// Description: Flags Certutil or BITSAdmin commands with transfer or decoding indicators.
// CVE: No specific CVE mapped
// Rule name: Certutil or BITSAdmin commands with transfer or decoding indicators
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: certutil_or_bitsadmin_commands_with_transfer_or_decoding_indicators
// Severity: HIGH
// MITRE ATT&CK: T1105, T1140
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | ImageFileName=/(certutil|bitsadmin)\.exe$/i | CommandLine=/(-urlcache|-decode|\/transfer|http)/i | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
