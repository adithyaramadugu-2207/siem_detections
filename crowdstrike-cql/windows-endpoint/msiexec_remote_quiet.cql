// Description: Windows Installer requests a remote MSI with reduced UI.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1218.007
// Technique scope: Msiexec (Direct)
// Rule name: Windows Installer requests a remote MSI with reduced UI
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: windows_installer_requests_a_remote_msi_with_reduced_ui
// Severity: HIGH
// Rationale: A remote package can run with little user interaction.
// Source: Process creation with complete executable path, host and arguments.
// Tuning: Exclude signed deployment packages from trusted repositories only.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])msiexec\.exe$/i
| CommandLine=/https:\/\//i
| CommandLine=/\.msi/i
| CommandLine=/\/q/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
