// Description: Windows Installer requests a remote MSI with reduced UI.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A remote package can run with little user interaction.
// Source: Process creation with complete executable path, host and arguments.
// Tuning: Exclude signed deployment packages from trusted repositories only.
// MITRE ATT&CK: T1218.007
// Enterprise visibility: Direct
// Related YARA-L rule: v20_msiexec_remote_quiet

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])msiexec\.exe$/i
| CommandLine=/https:\/\//i
| CommandLine=/\.msi/i
| CommandLine=/\/q/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
