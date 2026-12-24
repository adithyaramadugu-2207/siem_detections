// Description: Office requests system information in CSV format.
// CVE: No specific CVE mapped
// Rule name: Office requests system information in CSV format
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_requests_system_information_in_csv_format
// Severity: MEDIUM
// Rationale: A document may gather machine and patch details.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Verify authorized asset reporting templates.
// MITRE ATT&CK: T1082
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)systeminfo\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+\/fo\s+csv/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
