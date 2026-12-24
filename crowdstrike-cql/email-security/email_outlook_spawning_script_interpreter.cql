// Description: Flags Outlook or Thunderbird launching a shell, script host or DLL loader.
// CVE: No specific CVE mapped
// Rule name: Outlook or Thunderbird launching a shell, script host or DLL loader
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Email security
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ParentBaseFileName, ImageFileName, @timestamp, cid, ComputerName, CommandLine
// Related YARA-L rule: outlook_or_thunderbird_launching_a_shell_script_host_or_dll_loader
// Severity: CRITICAL
// MITRE ATT&CK: T1059
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | ParentBaseFileName=/^(outlook|thunderbird)\.exe$/i | ImageFileName=/(powershell|cmd|wscript|cscript|mshta|rundll32)\.exe$/i | table([@timestamp, cid, ComputerName, CommandLine])
