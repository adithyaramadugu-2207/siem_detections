// Description: AppCmd requests IIS module installation with a DLL path under Users Public. Confirm the module was registered and loaded.
// CVE: No specific CVE mapped
// Rule name: AppCmd requests IIS module installation with a DLL path under Users Public
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: iis_administration_utility_installs_a_native_module_from_a_public_user_directory
// Severity: HIGH
// Rationale: An untrusted library may execute in web worker processes.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Review IIS change tickets and verify module signature and worker load.
// MITRE ATT&CK: T1505.004
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)appcmd\.exe$/i
| CommandLine=/\s+install\s+module\s+/i
| CommandLine=/\/image:/i
| CommandLine=/\\Users\\Public\\/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
