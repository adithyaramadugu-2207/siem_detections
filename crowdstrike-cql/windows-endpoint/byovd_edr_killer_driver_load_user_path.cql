// Description: Flags driver file creation or kernel service commands referencing user-writable paths.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1562, T1068, T1569
// Severity: CRITICAL
// Related YARA-L rule: byovd_edr_killer_driver_load_user_path

(#event_simpleName=DriverLoad ImageFileName=/\\(Users|Temp|ProgramData|AppData)\\.*\.sys$/i)
OR
(#event_simpleName=ProcessRollup2 ImageFileName=/sc\.exe$/i CommandLine=/(create|config).*kernel.*\\(Users|Temp|ProgramData)\\/i)
| table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine, TargetFileName])
