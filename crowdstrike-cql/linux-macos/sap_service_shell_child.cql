// Description: Flags SAP service processes launching command interpreters.
// CVE: No specific CVE mapped
// Rule name: SAP service processes launching command interpreters
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux or macOS
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ParentBaseFileName, ImageFileName, @timestamp, cid, ComputerName, UserName, CommandLine
// Related YARA-L rule: sap_service_processes_launching_command_interpreters
// Severity: HIGH
// MITRE ATT&CK: T1059
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(sapstartsrv|disp\+work|icman)/i
| ImageFileName=/(sh|bash|cmd\.exe|powershell\.exe|pwsh\.exe)$/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
