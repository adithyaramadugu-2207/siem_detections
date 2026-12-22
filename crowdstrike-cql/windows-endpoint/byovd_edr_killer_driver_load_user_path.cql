// Description: Flags driver file creation or kernel service commands referencing user-writable paths.
// CVE: No specific CVE mapped
// Severity: CRITICAL
// Related YARA-L rule: byovd_edr_killer_driver_load_user_path
// MITRE ATT&CK: T1543.003
// Enterprise visibility: Partial

(#event_simpleName=DriverLoad ImageFileName=/\\(Users|Temp|ProgramData|AppData)\\.*\.sys$/i)
OR
(#event_simpleName=ProcessRollup2 ImageFileName=/sc\.exe$/i CommandLine=/(create|config).*kernel.*\\(Users|Temp|ProgramData)\\/i)
| table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine, TargetFileName])
