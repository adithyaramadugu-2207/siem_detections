// Description: Office requests disabling the AC standby timeout.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1653
// Technique scope: Power Settings (Direct)
// Rule name: Office requests disabling the AC standby timeout
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_requests_disabling_the_ac_standby_timeout
// Severity: HIGH
// Rationale: An unattended workstation may remain accessible for longer.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Confirm the active plan changed and exclude approved presentation workflows.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powercfg\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/standby-timeout-ac\s+0/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
