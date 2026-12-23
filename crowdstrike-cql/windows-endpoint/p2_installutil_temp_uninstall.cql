// Description: InstallUtil requests uninstallation of a temporary assembly.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Installer callbacks can execute untrusted code.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify publisher and exclude approved repair jobs.
// MITRE ATT&CK: T1218.004
// Enterprise visibility: Direct
// Related YARA-L rule: p2_installutil_temp_uninstall

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)InstallUtil\.exe$/i
| CommandLine=/\s+\/u\s+/i
| CommandLine=/\\Temp\\/i
| CommandLine=/\.dll/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
