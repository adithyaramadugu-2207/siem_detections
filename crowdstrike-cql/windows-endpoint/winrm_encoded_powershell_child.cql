// Description: The WinRM provider host launches PowerShell with an encoded command.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An opaque child command under a remoting host warrants immediate review of the session.
// Source: Windows process creation with direct parent image, child image, command line and host.
// Tuning: Baseline orchestration jobs by service account and script digest. Verify the logon source.
// MITRE ATT&CK: T1021.006
// Enterprise visibility: Direct
// Related YARA-L rule: winrm_encoded_powershell_child

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^wsmprovhost\.exe$/i
| ImageFileName=/(^|\\)(powershell|pwsh)\.exe$/i
| CommandLine=/\s-(enc|encodedcommand)\s+[a-z0-9+\/]{20,}/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName])
