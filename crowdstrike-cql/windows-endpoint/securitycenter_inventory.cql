// Description: WMIC requests security product display names from Security Center.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1518.001
// Technique scope: Security Software Discovery (Direct)
// Rule name: WMIC requests security product display names from Security Center
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: wmic_requests_security_product_display_names_from_security_center
// Severity: LOW
// Rationale: The query identifies defensive products.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Baseline endpoint inventory and verify the initiating process.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)wmic\.exe$/i
| CommandLine=/\/namespace:/i
| CommandLine=/SecurityCenter2/i
| CommandLine=/AntiVirusProduct/i
| CommandLine=/displayName/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
