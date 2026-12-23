// Description: Office or a script host launches the Windows vault utility to enumerate credentials.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: This parent and child combination may signal credential collection.
// Source: Windows process creation with host, parent image, target image and arguments.
// Tuning: Review approved inventory scripts and check for subsequent vault reads. Enumeration alone cannot establish secret retrieval.
// MITRE ATT&CK: T1555.004
// Enterprise visibility: Partial
// Related YARA-L rule: review_vault_script_parent

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)vaultcmd\.exe$/i
| ParentBaseFileName=/^(wscript|cscript|mshta|winword|excel)\.exe$/i
| CommandLine=/\/listcreds:/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
