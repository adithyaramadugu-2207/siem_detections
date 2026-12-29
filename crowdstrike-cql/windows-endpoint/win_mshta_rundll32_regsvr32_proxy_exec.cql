// Description: Flags signed Windows utilities invoked with remote URLs or script execution indicators.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1218.005, T1218.010, T1218.011
// Technique scope: Mshta | Regsvr32 | Rundll32 (Partial)
// Rule name: Signed Windows utilities invoked with remote URLs or script execution indicators
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: signed_windows_utilities_invoked_with_remote_urls_or_script_execution_indicators
// Severity: HIGH
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | ImageFileName=/(^|[\\\/])(mshta|rundll32|regsvr32)\.exe$/i | CommandLine=/(http|javascript:|vbscript:|scrobj\.dll|\.sct)/i | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
