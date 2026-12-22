// Description: Flags signed Windows utilities invoked with remote URLs or script execution indicators.
// CVE: No specific CVE mapped
// Severity: HIGH
// Related YARA-L rule: win_mshta_rundll32_regsvr32_proxy_exec
// MITRE ATT&CK: T1218.005, T1218.010, T1218.011
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | ImageFileName=/(mshta|rundll32|regsvr32)\.exe$/i | CommandLine=/(http|javascript:|vbscript:|scrobj\.dll|\.sct)/i | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
