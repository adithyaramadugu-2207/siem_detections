// Description: Flags Outlook or Thunderbird launching a shell, script host or DLL loader.
// CVE: No specific CVE mapped
// Severity: CRITICAL
// Related YARA-L rule: email_outlook_spawning_script_interpreter
// MITRE ATT&CK: T1059
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | ParentBaseFileName=/^(outlook|thunderbird)\.exe$/i | ImageFileName=/(powershell|cmd|wscript|cscript|mshta|rundll32)\.exe$/i | table([@timestamp, cid, ComputerName, CommandLine])
