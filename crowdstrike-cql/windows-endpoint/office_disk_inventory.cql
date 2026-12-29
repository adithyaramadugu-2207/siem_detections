// Description: Office requests local disk capacity and free space.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1680
// Technique scope: Local Storage Discovery (Direct)
// Rule name: Office requests local disk capacity and free space
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_requests_local_disk_capacity_and_free_space
// Severity: LOW
// Rationale: Available space can guide data staging.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Exclude authorized capacity reporting and confirm the queried host.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)wmic\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/logicaldisk\s+get/i
| CommandLine=/FreeSpace/i
| CommandLine=/Size/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
