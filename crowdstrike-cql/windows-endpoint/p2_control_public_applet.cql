// Description: Control Panel opens an applet from a public profile.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An applet can load executable code from shared storage.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check the resolved applet and enterprise support tools.
// MITRE ATT&CK: T1218.002
// Enterprise visibility: Direct
// Related YARA-L rule: p2_control_public_applet

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)control\.exe$/i
| CommandLine=/\\Users\\Public\\/i
| CommandLine=/\.cpl/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
