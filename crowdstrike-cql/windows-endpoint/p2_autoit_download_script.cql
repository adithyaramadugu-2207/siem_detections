// Description: AutoIt runs with a downloaded script path.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Downloaded automation can perform unattended desktop actions.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify the script origin and exclude approved software packaging.
// MITRE ATT&CK: T1059.010
// Enterprise visibility: Direct
// Related YARA-L rule: p2_autoit_download_script

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)AutoIt3\.exe$/i
| CommandLine=/\\Downloads\\/i
| CommandLine=/\.au3/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
