// Description: Installer utility requests installation of an untrusted temporary package on the macOS system volume.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Installer package hooks can execute with installation privileges.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Inspect package scripts and signature status and validate deployment approval.
// MITRE ATT&CK: T1546.016
// Enterprise visibility: Partial
// Related YARA-L rule: detect_untrusted_installer_package

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)installer$/i
| CommandLine=/-allowUntrusted/i
| CommandLine=/\s-pkg\s+"?(\/private)?\/tmp\/[^"]*\.pkg\b/i
| CommandLine=/\s-target\s+\/(\s|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
