// Description: Command line references a public repository download.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1105
// Technique scope: Ingress Tool Transfer (Partial)
// Rule name: Command line references a public repository download
// Prerequisites: CrowdStrike Falcon LogScale | windows-endpoint | Windows process creation with executable and command line
// Related YARA-L rule: resdev_endpoint_tool_acquisition_public_repo
// Scope: Validate parent context and expected administrative activity.
// Severity: HIGH
// Enterprise visibility: Partial
// Tuning: Verify transfer success and exclude approved software installers.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])(git|curl|wget|powershell|pwsh|certutil)(\.exe)?$/i
| CommandLine=/(raw\.githubusercontent\.com|gist\.githubusercontent\.com|pastebin\.com\/raw|github\.com\/.*\/releases\/download)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
