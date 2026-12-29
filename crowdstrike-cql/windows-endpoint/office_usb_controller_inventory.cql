// Description: Office requests USB controller device associations.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1120
// Technique scope: Peripheral Device Discovery (Direct)
// Rule name: Office requests USB controller device associations
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_requests_usb_controller_device_associations
// Severity: LOW
// Rationale: A document may identify attached devices.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Validate approved inventory workbooks and WMI results.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)wmic\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Win32_USBControllerDevice/i
| CommandLine=/\s+get\s+/i
| CommandLine=/Dependent/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
