// Description: Electron arguments reference JavaScript in temporary application storage.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A trusted runtime may execute an unreviewed local application.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check the actual entry point and signed development or update workflows.
// MITRE ATT&CK: T1218.015
// Enterprise visibility: Partial
// Related YARA-L rule: p2_electron_temp_javascript

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)electron\.exe$/i
| CommandLine=/\\AppData\\Local\\Temp/i
| CommandLine=/\.js/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
