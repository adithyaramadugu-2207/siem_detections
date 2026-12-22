// Description: Flags Veeam or IIS child commands and commands targeting backup or recovery services.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1190, T1490
// Severity: CRITICAL
// Related YARA-L rule: veeam_or_iis_shell_or_recovery_deletion

#event_simpleName=ProcessRollup2 | ((ParentBaseFileName=/^(w3wp|Veeam.*)\.exe$/i AND ImageFileName=/(cmd|powershell|pwsh|vssadmin|wbadmin)\.exe$/i)
  OR CommandLine=/(vssadmin.*delete\s+shadows|wbadmin\s+delete\s+catalog)/i) | table([@timestamp, cid, aid, ComputerName, ImageFileName, CommandLine])
