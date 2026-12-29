// Description: Office starts saved wireless profile enumeration.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1016.002
// Technique scope: Wi-Fi Discovery (Direct)
// Rule name: Office starts saved wireless profile enumeration
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_starts_saved_wireless_profile_enumeration
// Severity: LOW
// Rationale: A document process rarely needs wireless history.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Review approved wireless provisioning and the originating document.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)netsh\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/wlan\s+show\s+profiles/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
