// Description: Endpoint management or IIS worker launches a shell or utility, or child arguments contain monitored text. Review the process tree.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1552.001
// Technique scope: Credentials In Files (Partial)
// Rule name: Endpoint management or IIS worker shows unusual child process or credential-related activity
// Prerequisites: CrowdStrike Falcon LogScale | windows-endpoint | Windows process creation and file reads with parent image
// Related YARA-L rule: ivanti_iis_child_or_credential_activity
// Scope: Process evidence only. Verify file reads separately.
// Severity: CRITICAL
// Enterprise visibility: Partial
// Tuning: Only credential file access supports the mapping. Check signed service operations.

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/(LANDesk|Ivanti|EPM|w3wp\.exe)/i
| (ImageFileName=/(^|[\\\/])(cmd|powershell|pwsh|reg|rundll32)\.exe$/i OR CommandLine=/(Credential|Vault|connectionStrings|LANDesk)/i)
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
