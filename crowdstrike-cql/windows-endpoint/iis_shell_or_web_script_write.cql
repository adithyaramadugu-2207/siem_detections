// Description: Flags an IIS worker launching a shell, scripting tool or signed utility.
// CVE: No specific CVE mapped
// Severity: HIGH
// Related YARA-L rule: iis_shell_or_web_script_write
// MITRE ATT&CK: T1059
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | ParentBaseFileName=/^w3wp\.exe$/i | ImageFileName=/(cmd|powershell|pwsh|wscript|cscript|certutil|rundll32)\.exe$/i | table([@timestamp, cid, aid, ComputerName, ImageFileName, CommandLine])
