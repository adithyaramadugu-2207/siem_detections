// Description: Electron arguments reference JavaScript in temporary application storage.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1218.015
// Technique scope: Electron Applications (Partial)
// Rule name: Electron arguments reference JavaScript in temporary application storage
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: electron_arguments_reference_javascript_in_temporary_application_storage
// Severity: MEDIUM
// Rationale: A trusted runtime may execute an unreviewed local application.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check the actual entry point and signed development or update workflows.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)electron\.exe$/i
| CommandLine=/\\AppData\\Local\\Temp/i
| CommandLine=/\.js/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
