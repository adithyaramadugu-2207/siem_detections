// Veeam SPC Exploit / Backup Inhibition (CVE-2026-58072, CVE-2026-58073)
#event_simpleName=ProcessRollup2
| (ParentBaseFileName=/^(w3wp|Veeam.*)\.exe$/i AND ImageFileName=/(cmd|powershell|pwsh|vssadmin|wbadmin)\.exe$/i)
  OR CommandLine=/(vssadmin.*delete\s+shadows|wbadmin\s+delete\s+catalog)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
