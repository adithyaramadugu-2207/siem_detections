// Description: App-V publishing arguments reference PowerShell and a download method.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Publishing utilities rarely need inline script retrieval.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify management scripts and network activity.
// MITRE ATT&CK: T1216.002
// Enterprise visibility: Partial
// Related YARA-L rule: p2_appv_script_expression

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)SyncAppvPublishingServer\.exe$/i
| CommandLine=/powershell/i
| CommandLine=/downloadstring/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
