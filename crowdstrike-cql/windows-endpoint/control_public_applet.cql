// Description: Control Panel opens an applet from a public profile.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1218.002
// Technique scope: Control Panel (Direct)
// Rule name: Control Panel opens an applet from a public profile
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: control_panel_opens_an_applet_from_a_public_profile
// Severity: HIGH
// Rationale: An applet can load executable code from shared storage.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check the resolved applet and enterprise support tools.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)control\.exe$/i
| CommandLine=/\\Users\\Public\\/i
| CommandLine=/\.cpl/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
