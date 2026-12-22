// Description: Flags SAP service processes launching command interpreters.
// CVE: No specific CVE mapped
// Severity: HIGH
// Related YARA-L rule: sap_service_shell_child
// MITRE ATT&CK: T1059
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(sapstartsrv|disp\+work|icman)/i
| ImageFileName=/(sh|bash|cmd\.exe|powershell\.exe|pwsh\.exe)$/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
