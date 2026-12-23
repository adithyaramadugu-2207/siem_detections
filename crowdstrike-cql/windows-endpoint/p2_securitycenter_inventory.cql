// Description: WMIC requests security product display names from Security Center.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: The query identifies defensive products.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Baseline endpoint inventory and verify the initiating process.
// MITRE ATT&CK: T1518.001
// Enterprise visibility: Direct
// Related YARA-L rule: p2_securitycenter_inventory

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)wmic\.exe$/i
| CommandLine=/\/namespace:/i
| CommandLine=/SecurityCenter2/i
| CommandLine=/AntiVirusProduct/i
| CommandLine=/displayName/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
