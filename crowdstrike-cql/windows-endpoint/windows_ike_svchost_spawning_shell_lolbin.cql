// Description: Windows IKEEXT service host launches a shell, script host or utility. Investigate as partial evidence. Verify VPN diagnostics and inspect the child arguments and service identity.
// CVE: No specific CVE mapped
// Rule name: Windows IKEEXT service host launches a shell, script host or utility
// Severity: HIGH
// MITRE ATT&CK: T1059
// Enterprise visibility: Partial
// Prerequisites: Windows process creation with host, parent image and command line, child image and arguments.
// Related YARA-L rule: windows_ike_svchost_spawning_shell_lolbin

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^svchost\.exe$/i
| ImageFileName=/(^|[\\\/])(cmd|powershell|pwsh|wscript|cscript|rundll32|certutil)\.exe$/i
| ParentCommandLine=/IKEEXT/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
