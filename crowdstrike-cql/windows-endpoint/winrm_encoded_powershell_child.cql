// Description: The WinRM provider host launches PowerShell with an encoded command.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1021.006
// Technique scope: Windows Remote Management (Direct)
// Rule name: WinRM provider host launches PowerShell with an encoded command
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ParentBaseFileName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName
// Related YARA-L rule: winrm_provider_host_launches_powershell_with_an_encoded_command
// Severity: MEDIUM
// Rationale: An opaque child command under a remoting host warrants immediate review of the session.
// Source: Windows process creation with direct parent image, child image, command line and host.
// Tuning: Baseline orchestration jobs by service account and script digest. Verify the logon source.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^wsmprovhost\.exe$/i
| ImageFileName=/(^|\\)(powershell|pwsh)\.exe$/i
| CommandLine=/\s-(enc|encodedcommand)\s+[a-z0-9+\/]{20,}/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName])
