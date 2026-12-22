// Description: Flags SQL Server launching a command shell, PowerShell or Windows Script Host.
// CVE: No specific CVE mapped
// Severity: HIGH
// Related YARA-L rule: db_sql_server_shell_child
// MITRE ATT&CK: T1059
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | ParentBaseFileName=/^sqlservr\.exe$/i | ImageFileName=/(cmd|powershell|wscript)\.exe$/i | table([@timestamp, cid, ComputerName, CommandLine])
