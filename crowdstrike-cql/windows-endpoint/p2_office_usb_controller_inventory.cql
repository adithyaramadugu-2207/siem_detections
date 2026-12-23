// Description: Office requests USB controller device associations.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A document may identify attached devices.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Validate approved inventory workbooks and WMI results.
// MITRE ATT&CK: T1120
// Enterprise visibility: Direct
// Related YARA-L rule: p2_office_usb_controller_inventory

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)wmic\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Win32_USBControllerDevice/i
| CommandLine=/\s+get\s+/i
| CommandLine=/Dependent/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
