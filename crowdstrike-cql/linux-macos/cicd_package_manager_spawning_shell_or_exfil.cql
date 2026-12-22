// Description: Flags package tools or Node launching shells or transfer utilities with suspicious arguments.
// CVE: No specific CVE mapped
// Severity: HIGH
// Related YARA-L rule: cicd_package_manager_spawning_shell_or_exfil
// MITRE ATT&CK: T1195.001
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(npm|yarn|pnpm|pip|pip3|node)(\.exe)?$/i
| ImageFileName=/(sh|bash|cmd\.exe|powershell\.exe|pwsh\.exe|curl|wget)$/i
| CommandLine=/(http|https|env|token|secret|aws|ssh|base64)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
