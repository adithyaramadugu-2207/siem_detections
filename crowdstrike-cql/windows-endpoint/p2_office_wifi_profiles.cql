// Description: Office starts saved wireless profile enumeration.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A document process rarely needs wireless history.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Review approved wireless provisioning and the originating document.
// MITRE ATT&CK: T1016.002
// Enterprise visibility: Direct
// Related YARA-L rule: p2_office_wifi_profiles

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)netsh\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/wlan\s+show\s+profiles/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
