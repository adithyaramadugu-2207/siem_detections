// Description: Office requests disabling the AC standby timeout.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An unattended workstation may remain accessible for longer.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Confirm the active plan changed and exclude approved presentation workflows.
// MITRE ATT&CK: T1653
// Enterprise visibility: Direct
// Related YARA-L rule: p2_office_disables_sleep

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powercfg\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/standby-timeout-ac\s+0/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
