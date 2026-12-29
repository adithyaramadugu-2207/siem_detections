// Description: Office or a script host launches the Windows vault utility to enumerate credentials.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1555.004
// Technique scope: Windows Credential Manager (Partial)
// Rule name: Office or a script host launches the Windows vault utility to enumerate credentials
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_or_a_script_host_launches_the_windows_vault_utility_to_enumerate_credentials
// Severity: HIGH
// Rationale: This parent and child combination may signal credential collection.
// Source: Windows process creation with host, parent image, target image and arguments.
// Tuning: Review approved inventory scripts and check for subsequent vault reads. Enumeration alone cannot establish secret retrieval.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)vaultcmd\.exe$/i
| ParentBaseFileName=/^(wscript|cscript|mshta|winword|excel)\.exe$/i
| CommandLine=/\/listcreds:/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
