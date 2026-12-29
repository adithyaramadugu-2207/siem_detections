// Description: Chromium browser launches a command interpreter, script host, DLL loader or curl. Check browser extensions and protocol handlers before attributing exploitation.
// CVE: CVE-2026-85046
// MITRE ATT&CK: T1203
// Technique scope: Exploitation for Client Execution (Partial)
// Rule name: Chromium browser launches a command interpreter, script host, DLL loader or curl
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ParentBaseFileName, ImageFileName, @timestamp, cid, ComputerName, UserName, CommandLine
// Related YARA-L rule: chromium_interpreter_loader_or_curl_child
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-85046
// Enterprise visibility: Partial
// Severity: CRITICAL

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(chrome|msedge|brave)(\.exe)?$/i
| ImageFileName=/(^|[\\\/])(cmd\.exe|powershell\.exe|pwsh\.exe|mshta\.exe|rundll32\.exe|wscript\.exe|sh|bash|curl)$/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
