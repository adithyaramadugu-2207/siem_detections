// Description: VS Code requests a forced extension install from a temporary VSIX package.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1176.002
// Technique scope: IDE Extensions (Direct)
// Rule name: VS Code requests a forced extension install from a temporary VSIX package
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: vs_code_requests_a_forced_extension_install_from_a_temporary_vsix_package
// Severity: MEDIUM
// Rationale: Locally staged extensions can run under the developer identity.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check enterprise extension deployment and verify the installed publisher.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)code\.exe$/i
| CommandLine=/--install-extension/i
| CommandLine=/\\Temp\\/i
| CommandLine=/\.vsix\b/i
| CommandLine=/--force/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
