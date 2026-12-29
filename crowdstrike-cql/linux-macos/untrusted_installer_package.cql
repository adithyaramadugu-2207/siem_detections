// Description: Installer utility requests installation of an untrusted temporary package on the macOS system volume.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1546.016
// Technique scope: Installer Packages (Partial)
// Rule name: Installer utility requests installation of an untrusted temporary package on the macOS system volume
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: installer_utility_requests_installation_of_an_untrusted_temporary_package_on_the_macos_system_volume
// Severity: HIGH
// Rationale: Installer package hooks can execute with installation privileges.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Inspect package scripts and signature status and validate deployment approval.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)installer$/i
| CommandLine=/-allowUntrusted/i
| CommandLine=/\s-pkg\s+"?(\/private)?\/tmp\/[^"]*\.pkg\b/i
| CommandLine=/\s-target\s+\/(\s|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
